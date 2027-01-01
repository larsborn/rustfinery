//! The VP8 (lossy) encoder of libwebp 1.6.0: `webp_enc.c` (InitVP8Encoder), `analysis_enc.c`,
//! `iterator_enc.c`, `quant_enc.c`, `cost_enc.c` with `dsp/cost.c`, `frame_enc.c`,
//! `token_enc.c`, `filter_enc.c`, `tree_enc.c` and `syntax_enc.c`, single-threaded, without the
//! statistics that only fill `WebPAuxStats`.

use super::bitwriter::BitWriter;
use super::csp::YuvPicture;
use super::dsp::*;
use super::tables::*;
use super::Config;

const NUM_MB_SEGMENTS: usize = 4;
const NUM_TYPES: usize = 4;
const NUM_BANDS: usize = 8;
const NUM_CTX: usize = 3;
const NUM_PROBAS: usize = 11;
const MAX_VARIABLE_LEVEL: usize = 67;
const NUM_BMODES: usize = 10;
const NUM_PRED_MODES: usize = 4;

const YUV_SIZE_ENC: usize = BPS * 16;
const PRED_SIZE_ENC: usize = 32 * BPS + 16 * BPS + 8 * BPS;
const Y_OFF_ENC: usize = 0;
const U_OFF_ENC: usize = 16;
const V_OFF_ENC: usize = 16 + 8;

const MAX_COST: i64 = 0x7fffffffffffff;
const ERROR_DIFFUSION_QUALITY: f32 = 98.0;

const RD_OPT_NONE: i32 = 0;
const RD_OPT_BASIC: i32 = 1;
const RD_OPT_TRELLIS: i32 = 2;
const RD_OPT_TRELLIS_ALL: i32 = 3;

const B_DC_PRED: u8 = 0;

const VP8_SCAN: [usize; 16] = [
    0, 4, 8, 12, 4 * BPS, 4 + 4 * BPS, 8 + 4 * BPS, 12 + 4 * BPS, 8 * BPS, 4 + 8 * BPS, 8 + 8 * BPS, 12 + 8 * BPS,
    12 * BPS, 4 + 12 * BPS, 8 + 12 * BPS, 12 + 12 * BPS,
];
const VP8_SCAN_UV: [usize; 8] = [0, 4, 4 * BPS, 4 + 4 * BPS, 8, 12, 8 + 4 * BPS, 12 + 4 * BPS];
const I16_MODE_OFFSETS: [usize; 4] = [I16DC16, I16TM16, I16VE16, I16HE16];
const UV_MODE_OFFSETS: [usize; 4] = [C8DC8, C8TM8, C8VE8, C8HE8];
const I4_MODE_OFFSETS: [usize; NUM_BMODES] = [I4DC4, I4TM4, I4VE4, I4HE4, I4RD4, I4VR4, I4LD4, I4VL4, I4HD4, I4HU4];
const WEIGHT_Y: [u16; 16] = [38, 32, 20, 9, 32, 28, 17, 7, 20, 17, 10, 4, 9, 7, 4, 2];
const WEIGHT_TRELLIS: [u16; 16] = [30, 27, 19, 11, 27, 24, 17, 10, 19, 17, 12, 8, 11, 10, 8, 6];
const TOP_LEFT_I4: [usize; 16] = [17, 21, 25, 29, 13, 17, 21, 25, 9, 13, 17, 21, 5, 9, 13, 17];
const BIAS_MATRICES: [[u32; 2]; 3] = [[96, 110], [96, 108], [110, 115]];
const FREQ_SHARPENING: [u16; 16] = [0, 30, 60, 90, 30, 60, 90, 90, 60, 90, 90, 90, 90, 90, 90, 90];
const SHARPEN_BITS: u32 = 11;
const CAT3: [u8; 3] = [173, 148, 140];
const CAT4: [u8; 4] = [176, 155, 140, 135];
const CAT5: [u8; 5] = [180, 157, 141, 134, 130];
const CAT6: [u8; 11] = [254, 254, 243, 230, 196, 177, 153, 140, 133, 130, 129];

const FLATNESS_LIMIT_I16: i32 = 0;
const FLATNESS_LIMIT_I4: i32 = 3;
const FLATNESS_LIMIT_UV: i32 = 2;
const FLATNESS_PENALTY: i64 = 140;
const RD_DISTO_MULT: i64 = 256;

const VP8_MAX_PARTITION0_SIZE: u64 = 1 << 19;
const PARTITION0_SIZE_LIMIT: u64 = (VP8_MAX_PARTITION0_SIZE - 2048) << 11;

#[derive(Clone, Copy, Default)]
struct MBInfo {
    type_: u8,
    uv_mode: u8,
    skip: u8,
    segment: u8,
    alpha: u8,
}

#[derive(Clone, Copy, Default)]
struct SegmentInfo {
    y1: Matrix,
    y2: Matrix,
    uv: Matrix,
    alpha: i32,
    beta: i32,
    quant: i32,
    fstrength: i32,
    max_edge: i32,
    min_disto: i32,
    lambda_i16: i32,
    lambda_i4: i32,
    lambda_uv: i32,
    lambda_mode: i32,
    tlambda: i32,
    lambda_trellis_i16: i32,
    lambda_trellis_i4: i32,
    lambda_trellis_uv: i32,
    i4_penalty: i64,
}

type ProbaArray = [[[u8; NUM_PROBAS]; NUM_CTX]; NUM_BANDS];
type StatsArray = [[[u32; NUM_PROBAS]; NUM_CTX]; NUM_BANDS];
type CostArray = [[[u16; MAX_VARIABLE_LEVEL + 1]; NUM_CTX]; NUM_BANDS];

struct EncProba {
    segments: [u8; 3],
    skip_proba: u8,
    coeffs: [ProbaArray; NUM_TYPES],
    stats: [StatsArray; NUM_TYPES],
    level_cost: [CostArray; NUM_TYPES],
    dirty: bool,
    use_skip_proba: bool,
    nb_skip: i32,
}

#[derive(Clone)]
struct ModeScore {
    d: i64,
    sd: i64,
    h: i64,
    r: i64,
    score: i64,
    y_dc_levels: [i16; 16],
    y_ac_levels: [[i16; 16]; 16],
    uv_levels: [[i16; 16]; 8],
    mode_i16: i32,
    modes_i4: [u8; 16],
    mode_uv: i32,
    nz: u32,
    derr: [[i8; 3]; 2],
}

impl ModeScore {
    fn new() -> ModeScore {
        ModeScore {
            d: 0,
            sd: 0,
            h: 0,
            r: 0,
            score: MAX_COST,
            y_dc_levels: [0; 16],
            y_ac_levels: [[0; 16]; 16],
            uv_levels: [[0; 16]; 8],
            mode_i16: 0,
            modes_i4: [0; 16],
            mode_uv: 0,
            nz: 0,
            derr: [[0; 3]; 2],
        }
    }
    fn init_score(&mut self) {
        self.d = 0;
        self.sd = 0;
        self.r = 0;
        self.h = 0;
        self.nz = 0;
        self.score = MAX_COST;
    }
    fn copy_score(&mut self, src: &ModeScore) {
        self.d = src.d;
        self.sd = src.sd;
        self.r = src.r;
        self.h = src.h;
        self.nz = src.nz;
        self.score = src.score;
    }
    fn add_score(&mut self, src: &ModeScore) {
        self.d += src.d;
        self.sd += src.sd;
        self.r += src.r;
        self.h += src.h;
        self.nz |= src.nz;
        self.score += src.score;
    }
    fn set_rd_score(&mut self, lambda: i32) {
        self.score = (self.r + self.h) * lambda as i64 + RD_DISTO_MULT * (self.d + self.sd);
    }
}

type DError = [[i8; 2]; 2];

/// The macroblock iterator (`VP8EncIterator`); positions into the encoder's arrays are indices.
struct Iter {
    x: usize,
    y: usize,
    yuv_in: Vec<u8>,
    yuv_out: Vec<u8>,
    yuv_out2: Vec<u8>,
    yuv_p: Vec<u8>,
    /// index of the current macroblock in `mb_info`
    mb: usize,
    /// index into `preds`
    preds: usize,
    /// index into `nz`
    nz: usize,
    i4_boundary: [u8; 40],
    i4_top: usize,
    i4: usize,
    top_nz: [i32; 9],
    left_nz: [i32; 9],
    do_trellis: bool,
    count_down: i32,
    left_derr: DError,
    /// y_left at 1 (index 0 is the top-left), u_left at 33, v_left at 49
    left: [u8; 64],
    /// `Some` while the top samples come from the analysis scratch buffer
    scratch_top: Option<[u8; 32]>,
    /// offset of y_top / uv_top in the encoder's top arrays
    top_off: usize,
}

const Y_LEFT: usize = 1;
const U_LEFT: usize = 33;
const V_LEFT: usize = 49;

struct Encoder<'a> {
    config: &'a Config,
    pic: &'a YuvPicture,
    filter_simple: bool,
    filter_level: i32,
    filter_sharpness: i32,
    i4x4_lf_delta: i32,
    seg_num_segments: usize,
    seg_update_map: bool,
    seg_size: i32,
    profile: i32,
    mb_w: usize,
    mb_h: usize,
    preds_w: usize,
    num_parts: usize,
    bw: BitWriter,
    parts: Vec<BitWriter>,
    tokens: Vec<u16>,
    dqm: [SegmentInfo; NUM_MB_SEGMENTS],
    base_quant: i32,
    alpha: i32,
    uv_alpha: i32,
    dq_y1_dc: i32,
    dq_y2_dc: i32,
    dq_y2_ac: i32,
    dq_uv_dc: i32,
    dq_uv_ac: i32,
    proba: Box<EncProba>,
    method: i32,
    rd_opt_level: i32,
    max_i4_header_bits: i32,
    mb_header_limit: i64,
    use_tokens: bool,
    mb_info: Vec<MBInfo>,
    preds: Vec<u8>,
    preds_base: usize,
    nz: Vec<u32>,
    y_top: Vec<u8>,
    uv_top: Vec<u8>,
    top_derr: Option<Vec<DError>>,
}

fn clip(v: i32, m: i32, mx: i32) -> i32 {
    if v < m {
        m
    } else if v > mx {
        mx
    } else {
        v
    }
}

#[inline]
fn bit_cost(bit: bool, proba: u8) -> i32 {
    if !bit {
        VP8EntropyCost[proba as usize] as i32
    } else {
        VP8EntropyCost[255 - proba as usize] as i32
    }
}

#[inline]
fn level_cost(table: &[u16; MAX_VARIABLE_LEVEL + 1], level: i32) -> i32 {
    VP8LevelFixedCosts[level as usize] as i32 + table[if level as usize > MAX_VARIABLE_LEVEL { MAX_VARIABLE_LEVEL } else { level as usize }] as i32
}

#[inline]
fn record_stats(bit: bool, stats: &mut u32) -> bool {
    let mut p = *stats;
    if p >= 0xfffe0000 {
        p = ((p.wrapping_add(1)) >> 1) & 0x7fff7fff;
    }
    p = p.wrapping_add(0x00010000 + bit as u32);
    *stats = p;
    bit
}

/// `VP8Residual`.
struct Residual<'c> {
    first: usize,
    last: i32,
    coeffs: &'c [i16],
    coeff_type: usize,
}

impl<'c> Residual<'c> {
    /// `VP8InitResidual` + `VP8SetResidualCoeffs`.
    fn new(first: usize, coeff_type: usize, coeffs: &'c [i16]) -> Residual<'c> {
        let mut last = -1;
        for n in (0..16).rev() {
            if coeffs[n] != 0 {
                last = n as i32;
                break;
            }
        }
        Residual { first, last, coeffs, coeff_type }
    }
}

impl EncProba {
    fn costs(&self, ctype: usize, n: usize, ctx: usize) -> &[u16; MAX_VARIABLE_LEVEL + 1] {
        &self.level_cost[ctype][VP8EncBands[n] as usize][ctx]
    }

    /// `VP8CalculateLevelCosts`.
    fn calculate_level_costs(&mut self) {
        if !self.dirty {
            return;
        }
        for ctype in 0..NUM_TYPES {
            for band in 0..NUM_BANDS {
                for ctx in 0..NUM_CTX {
                    let p = self.coeffs[ctype][band][ctx];
                    let cost0 = if ctx > 0 { bit_cost(true, p[0]) } else { 0 };
                    let cost_base = bit_cost(true, p[1]) + cost0;
                    let table = &mut self.level_cost[ctype][band][ctx];
                    table[0] = (bit_cost(false, p[1]) + cost0) as u16;
                    for v in 1..=MAX_VARIABLE_LEVEL {
                        table[v] = (cost_base + variable_level_cost(v, &p)) as u16;
                    }
                }
            }
        }
        self.dirty = false;
    }

    /// `GetResidualCost_C`.
    fn residual_cost(&self, ctx0: usize, res: &Residual) -> i32 {
        let mut n = res.first;
        let t_ = res.coeff_type;
        let p0 = self.coeffs[t_][n][ctx0][0];
        let mut t = self.costs(t_, n, ctx0);
        let mut cost = if ctx0 == 0 { bit_cost(true, p0) } else { 0 };
        if res.last < 0 {
            return bit_cost(false, p0);
        }
        while (n as i32) < res.last {
            let v = (res.coeffs[n] as i32).abs();
            let ctx = if v >= 2 { 2 } else { v as usize };
            cost += level_cost(t, v);
            t = self.costs(t_, n + 1, ctx);
            n += 1;
        }
        let v = (res.coeffs[n] as i32).abs();
        cost += level_cost(t, v);
        if n < 15 {
            let b = VP8EncBands[n + 1] as usize;
            let ctx = if v == 1 { 1 } else { 2 };
            let last_p0 = self.coeffs[t_][b][ctx][0];
            cost += bit_cost(false, last_p0);
        }
        cost
    }

    /// `VP8RecordCoeffs`.
    fn record_coeffs(&mut self, ctx: usize, res: &Residual) -> i32 {
        let t = res.coeff_type;
        let mut n = res.first;
        let mut band = n;
        let mut c = ctx;
        if res.last < 0 {
            record_stats(false, &mut self.stats[t][band][c][0]);
            return 0;
        }
        while n as i32 <= res.last {
            record_stats(true, &mut self.stats[t][band][c][0]);
            let mut v;
            loop {
                v = res.coeffs[n] as i32;
                n += 1;
                if v != 0 {
                    break;
                }
                record_stats(false, &mut self.stats[t][band][c][1]);
                band = VP8EncBands[n] as usize;
                c = 0;
            }
            record_stats(true, &mut self.stats[t][band][c][1]);
            if !record_stats(2u32 < (v + 1) as u32, &mut self.stats[t][band][c][2]) {
                band = VP8EncBands[n] as usize;
                c = 1;
            } else {
                v = v.abs();
                if v > MAX_VARIABLE_LEVEL as i32 {
                    v = MAX_VARIABLE_LEVEL as i32;
                }
                let bits = VP8LevelCodes[v as usize - 1][1] as i32;
                let mut pattern = VP8LevelCodes[v as usize - 1][0] as i32;
                let mut i = 0;
                loop {
                    pattern >>= 1;
                    if pattern == 0 {
                        break;
                    }
                    let mask = 2 << i;
                    if pattern & 1 != 0 {
                        record_stats(bits & mask != 0, &mut self.stats[t][band][c][3 + i]);
                    }
                    i += 1;
                }
                band = VP8EncBands[n] as usize;
                c = 2;
            }
        }
        if n < 16 {
            record_stats(false, &mut self.stats[t][band][c][0]);
        }
        1
    }
}

fn variable_level_cost(level: usize, probas: &[u8; NUM_PROBAS]) -> i32 {
    let mut pattern = VP8LevelCodes[level - 1][0] as i32;
    let mut bits = VP8LevelCodes[level - 1][1] as i32;
    let mut cost = 0;
    let mut i = 2;
    while pattern != 0 {
        if pattern & 1 != 0 {
            cost += bit_cost(bits & 1 != 0, probas[i]);
        }
        bits >>= 1;
        pattern >>= 1;
        i += 1;
    }
    cost
}

const FIXED_PROBA_BIT: u16 = 1 << 14;

#[inline]
fn token_id(t: usize, b: usize, ctx: usize) -> u32 {
    (NUM_PROBAS * (ctx + NUM_CTX * (b + NUM_BANDS * t))) as u32
}

impl<'a> Encoder<'a> {
    fn new(config: &'a Config, pic: &'a YuvPicture) -> Encoder<'a> {
        let use_filter = config.filter_strength > 0 || config.autofilter > 0;
        let mb_w = (pic.width + 15) >> 4;
        let mb_h = (pic.height + 15) >> 4;
        let preds_w = 4 * mb_w + 1;
        let preds_h = 4 * mb_h + 1;
        let top_stride = mb_w * 16;
        let top_derr = if config.quality <= ERROR_DIFFUSION_QUALITY || config.pass > 1 {
            Some(vec![[[0i8; 2]; 2]; mb_w])
        } else {
            None
        };
        let mut enc = Encoder {
            config,
            pic,
            filter_simple: true,
            filter_level: 0,
            filter_sharpness: 0,
            i4x4_lf_delta: 0,
            seg_num_segments: config.segments as usize,
            seg_update_map: config.segments > 1,
            seg_size: 0,
            profile: if use_filter { if config.filter_type == 1 { 0 } else { 1 } } else { 2 },
            mb_w,
            mb_h,
            preds_w,
            num_parts: 1 << config.partitions,
            bw: BitWriter::new(),
            parts: Vec::new(),
            tokens: Vec::new(),
            dqm: [SegmentInfo::default(); NUM_MB_SEGMENTS],
            base_quant: 0,
            alpha: 0,
            uv_alpha: 0,
            dq_y1_dc: 0,
            dq_y2_dc: 0,
            dq_y2_ac: 0,
            dq_uv_dc: 0,
            dq_uv_ac: 0,
            proba: Box::new(EncProba {
                segments: [255; 3],
                skip_proba: 0,
                coeffs: VP8CoeffsProba0,
                stats: [[[[0; NUM_PROBAS]; NUM_CTX]; NUM_BANDS]; NUM_TYPES],
                level_cost: [[[[0; MAX_VARIABLE_LEVEL + 1]; NUM_CTX]; NUM_BANDS]; NUM_TYPES],
                dirty: true,
                use_skip_proba: false,
                nb_skip: 0,
            }),
            method: 0,
            rd_opt_level: 0,
            max_i4_header_bits: 0,
            mb_header_limit: 0,
            use_tokens: false,
            mb_info: vec![MBInfo::default(); mb_w * mb_h],
            preds: vec![0; preds_w * preds_h + 1],
            preds_base: 1 + preds_w,
            nz: vec![0; mb_w + 1],
            y_top: vec![0; top_stride],
            uv_top: vec![0; top_stride],
            top_derr,
        };
        // MapConfigToTools
        let method = config.method;
        let limit = 100 - config.partition_limit;
        enc.method = method;
        enc.rd_opt_level = if method >= 6 {
            RD_OPT_TRELLIS_ALL
        } else if method >= 5 {
            RD_OPT_TRELLIS
        } else if method >= 3 {
            RD_OPT_BASIC
        } else {
            RD_OPT_NONE
        };
        enc.max_i4_header_bits = 256 * 16 * 16 * (limit * limit) / (100 * 100);
        enc.mb_header_limit = 256i64 * 510 * 8 * 1024 / (mb_w * mb_h) as i64;
        if !config.low_memory {
            enc.use_tokens = enc.rd_opt_level >= RD_OPT_BASIC;
            if enc.use_tokens {
                enc.num_parts = 1;
            }
        }
        // ResetBoundaryPredictions
        let base = enc.preds_base;
        for i in -1..(4 * mb_w as isize) {
            enc.preds[(base as isize - preds_w as isize + i) as usize] = B_DC_PRED;
        }
        for i in 0..4 * mb_h {
            enc.preds[base - 1 + i * preds_w] = B_DC_PRED;
        }
        enc
    }

    // ---------------------------------------------------------------- iterator

    fn new_iter(&self) -> Iter {
        let mut it = Iter {
            x: 0,
            y: 0,
            yuv_in: vec![0; YUV_SIZE_ENC],
            yuv_out: vec![0; YUV_SIZE_ENC],
            yuv_out2: vec![0; YUV_SIZE_ENC],
            yuv_p: vec![0; PRED_SIZE_ENC],
            mb: 0,
            preds: 0,
            nz: 0,
            i4_boundary: [0; 40],
            i4_top: 0,
            i4: 0,
            top_nz: [0; 9],
            left_nz: [0; 9],
            do_trellis: false,
            count_down: 0,
            left_derr: [[0; 2]; 2],
            left: [0; 64],
            scratch_top: None,
            top_off: 0,
        };
        self.set_row(&mut it, 0);
        it.count_down = (self.mb_w * self.mb_h) as i32;
        it.do_trellis = false;
        it
    }

    /// `VP8IteratorInit` (which also resets the top context of the encoder).
    fn iterator_init(&mut self) -> Iter {
        let it = self.new_iter();
        self.y_top.fill(127);
        self.uv_top.fill(127);
        for v in self.nz[1..].iter_mut() {
            *v = 0;
        }
        if let Some(d) = self.top_derr.as_mut() {
            for e in d.iter_mut() {
                *e = [[0; 2]; 2];
            }
        }
        it
    }

    fn init_left(&self, it: &mut Iter) {
        let v = if it.y > 0 { 129 } else { 127 };
        it.left[Y_LEFT - 1] = v;
        it.left[U_LEFT - 1] = v;
        it.left[V_LEFT - 1] = v;
        it.left[Y_LEFT..Y_LEFT + 16].fill(129);
        it.left[U_LEFT..U_LEFT + 8].fill(129);
        it.left[V_LEFT..V_LEFT + 8].fill(129);
        it.left_nz[8] = 0;
        if self.top_derr.is_some() {
            it.left_derr = [[0; 2]; 2];
        }
    }

    fn set_row(&self, it: &mut Iter, y: usize) {
        it.x = 0;
        it.y = y;
        it.preds = self.preds_base + y * 4 * self.preds_w;
        it.nz = 1;
        it.mb = y * self.mb_w;
        it.top_off = 0;
        it.scratch_top = None;
        self.init_left(it);
    }

    fn y_top<'s>(&'s self, it: &'s Iter) -> &'s [u8] {
        match &it.scratch_top {
            Some(s) => &s[..16],
            None => &self.y_top[it.top_off..],
        }
    }

    fn uv_top<'s>(&'s self, it: &'s Iter) -> &'s [u8] {
        match &it.scratch_top {
            Some(s) => &s[16..32],
            None => &self.uv_top[it.top_off..it.top_off + 16],
        }
    }

    /// `VP8IteratorImport`.
    fn import(&self, it: &mut Iter, with_tmp: bool) {
        let pic = self.pic;
        let (x, y) = (it.x, it.y);
        let ysrc = (y * pic.y_stride + x) * 16;
        let usrc = (y * pic.uv_stride + x) * 8;
        let w = (pic.width - x * 16).min(16);
        let h = (pic.height - y * 16).min(16);
        let uv_w = (w + 1) >> 1;
        let uv_h = (h + 1) >> 1;
        import_block(&pic.y, ysrc, pic.y_stride, &mut it.yuv_in, Y_OFF_ENC, w, h, 16);
        import_block(&pic.u, usrc, pic.uv_stride, &mut it.yuv_in, U_OFF_ENC, uv_w, uv_h, 8);
        import_block(&pic.v, usrc, pic.uv_stride, &mut it.yuv_in, V_OFF_ENC, uv_w, uv_h, 8);
        if !with_tmp {
            return;
        }
        if x == 0 {
            self.init_left(it);
        } else {
            if y == 0 {
                it.left[Y_LEFT - 1] = 127;
                it.left[U_LEFT - 1] = 127;
                it.left[V_LEFT - 1] = 127;
            } else {
                it.left[Y_LEFT - 1] = pic.y[ysrc - 1 - pic.y_stride];
                it.left[U_LEFT - 1] = pic.u[usrc - 1 - pic.uv_stride];
                it.left[V_LEFT - 1] = pic.v[usrc - 1 - pic.uv_stride];
            }
            import_line(&pic.y, ysrc - 1, pic.y_stride, &mut it.left[Y_LEFT..], h, 16);
            import_line(&pic.u, usrc - 1, pic.uv_stride, &mut it.left[U_LEFT..], uv_h, 8);
            import_line(&pic.v, usrc - 1, pic.uv_stride, &mut it.left[V_LEFT..], uv_h, 8);
        }
        let mut tmp = [0u8; 32];
        if y == 0 {
            tmp.fill(127);
        } else {
            import_line(&pic.y, ysrc - pic.y_stride, 1, &mut tmp[0..], w, 16);
            import_line(&pic.u, usrc - pic.uv_stride, 1, &mut tmp[16..], uv_w, 8);
            import_line(&pic.v, usrc - pic.uv_stride, 1, &mut tmp[24..], uv_w, 8);
        }
        it.scratch_top = Some(tmp);
    }

    fn nz_to_bytes(&self, it: &mut Iter) {
        let tnz = self.nz[it.nz];
        let lnz = self.nz[it.nz - 1];
        let bit = |v: u32, n: u32| ((v >> n) & 1) as i32;
        it.top_nz = [
            bit(tnz, 12),
            bit(tnz, 13),
            bit(tnz, 14),
            bit(tnz, 15),
            bit(tnz, 18),
            bit(tnz, 19),
            bit(tnz, 22),
            bit(tnz, 23),
            bit(tnz, 24),
        ];
        let l8 = it.left_nz[8];
        it.left_nz = [
            bit(lnz, 3),
            bit(lnz, 7),
            bit(lnz, 11),
            bit(lnz, 15),
            bit(lnz, 17),
            bit(lnz, 19),
            bit(lnz, 21),
            bit(lnz, 23),
            l8,
        ];
    }

    fn bytes_to_nz(&mut self, it: &Iter) {
        let t = &it.top_nz;
        let l = &it.left_nz;
        let mut nz: u32 = 0;
        nz |= ((t[0] << 12) | (t[1] << 13)) as u32;
        nz |= ((t[2] << 14) | (t[3] << 15)) as u32;
        nz |= ((t[4] << 18) | (t[5] << 19)) as u32;
        nz |= ((t[6] << 22) | (t[7] << 23)) as u32;
        nz |= (t[8] << 24) as u32;
        nz |= ((l[0] << 3) | (l[1] << 7)) as u32;
        nz |= (l[2] << 11) as u32;
        nz |= ((l[4] << 17) | (l[6] << 21)) as u32;
        self.nz[it.nz] = nz;
    }

    /// `VP8IteratorSaveBoundary`.
    fn save_boundary(&mut self, it: &mut Iter) {
        let (x, y) = (it.x, it.y);
        if x < self.mb_w - 1 {
            for i in 0..16 {
                it.left[Y_LEFT + i] = it.yuv_out[Y_OFF_ENC + 15 + i * BPS];
            }
            for i in 0..8 {
                it.left[U_LEFT + i] = it.yuv_out[U_OFF_ENC + 7 + i * BPS];
                it.left[V_LEFT + i] = it.yuv_out[U_OFF_ENC + 15 + i * BPS];
            }
            let yt15 = self.y_top(it)[15];
            let ut7 = self.uv_top(it)[7];
            let vt7 = self.uv_top(it)[15];
            it.left[Y_LEFT - 1] = yt15;
            it.left[U_LEFT - 1] = ut7;
            it.left[V_LEFT - 1] = vt7;
        }
        if y < self.mb_h - 1 {
            let o = it.top_off;
            self.y_top[o..o + 16].copy_from_slice(&it.yuv_out[Y_OFF_ENC + 15 * BPS..Y_OFF_ENC + 15 * BPS + 16]);
            self.uv_top[o..o + 16].copy_from_slice(&it.yuv_out[U_OFF_ENC + 7 * BPS..U_OFF_ENC + 7 * BPS + 16]);
        }
    }

    /// `VP8IteratorNext`.
    fn next(&self, it: &mut Iter) -> bool {
        it.x += 1;
        if it.x == self.mb_w {
            it.y += 1;
            self.set_row(it, it.y);
        } else {
            it.preds += 4;
            it.mb += 1;
            it.nz += 1;
            it.top_off += 16;
            it.scratch_top = None;
        }
        it.count_down -= 1;
        0 < it.count_down
    }

    fn set_intra16_mode(&mut self, it: &Iter, mode: u8) {
        let mut p = it.preds;
        for _ in 0..4 {
            self.preds[p..p + 4].fill(mode);
            p += self.preds_w;
        }
        self.mb_info[it.mb].type_ = 1;
    }

    fn set_intra4_mode(&mut self, it: &Iter, modes: &[u8; 16]) {
        let mut p = it.preds;
        for y in 0..4 {
            self.preds[p..p + 4].copy_from_slice(&modes[4 * y..4 * y + 4]);
            p += self.preds_w;
        }
        self.mb_info[it.mb].type_ = 0;
    }

    /// `VP8IteratorStartI4`.
    fn start_i4(&self, it: &mut Iter) {
        it.i4 = 0;
        it.i4_top = TOP_LEFT_I4[0];
        for i in 0..17 {
            it.i4_boundary[i] = it.left[Y_LEFT + 15 - i];
        }
        let top = self.y_top(it);
        let mut b = [0u8; 20];
        b[..16].copy_from_slice(&top[..16]);
        if it.x < self.mb_w - 1 {
            b[16..20].copy_from_slice(&top[16..20]);
        } else {
            let v = top[15];
            b[16..20].fill(v);
        }
        it.i4_boundary[17..37].copy_from_slice(&b);
        self.nz_to_bytes(it);
    }

    /// `VP8IteratorRotateI4` with `yuv_out` being the buffer of the reconstructed blocks.
    fn rotate_i4(it: &mut Iter, blocks: &[u8], bo: usize) -> bool {
        let blk = bo + VP8_SCAN[it.i4];
        let top = it.i4_top;
        for i in 0..=3 {
            it.i4_boundary[top - 4 + i] = blocks[blk + i + 3 * BPS];
        }
        if (it.i4 & 3) != 3 {
            for i in 0..=2 {
                it.i4_boundary[top + i] = blocks[blk + 3 + (2 - i) * BPS];
            }
        } else {
            for i in 0..=3 {
                it.i4_boundary[top + i] = it.i4_boundary[top + i + 4];
            }
        }
        it.i4 += 1;
        if it.i4 == 16 {
            return false;
        }
        it.i4_top = TOP_LEFT_I4[it.i4];
        true
    }

    // ---------------------------------------------------------------- predictions

    fn make_luma16_preds(&self, it: &mut Iter) {
        let left = if it.x > 0 { Some(it.left[Y_LEFT - 1..Y_LEFT + 16].to_vec()) } else { None };
        let top = if it.y > 0 { Some(self.y_top(it)[..16].to_vec()) } else { None };
        pred_luma16(&mut it.yuv_p, left.as_deref(), top.as_deref());
    }

    fn make_chroma8_preds(&self, it: &mut Iter) {
        let left = if it.x > 0 { Some(it.left[U_LEFT - 1..V_LEFT + 8].to_vec()) } else { None };
        let top = if it.y > 0 { Some(self.uv_top(it)[..16].to_vec()) } else { None };
        pred_chroma8(&mut it.yuv_p, left.as_deref(), top.as_deref());
    }

    fn make_intra4_preds(it: &mut Iter) {
        let b = it.i4_boundary;
        pred_luma4(&mut it.yuv_p, &b, it.i4_top);
    }

    // ---------------------------------------------------------------- analysis

    fn mb_analyze_best_intra16_mode(&mut self, it: &mut Iter) -> i32 {
        let mut best_alpha = -1;
        let mut best_mode = 0;
        self.make_luma16_preds(it);
        for mode in 0..2 {
            let h = collect_histogram(&it.yuv_in, Y_OFF_ENC, &it.yuv_p, I16_MODE_OFFSETS[mode], 0, 16);
            let alpha = get_alpha(&h);
            if alpha > best_alpha {
                best_alpha = alpha;
                best_mode = mode;
            }
        }
        self.set_intra16_mode(it, best_mode as u8);
        best_alpha
    }

    fn fast_mb_analyze(&mut self, it: &mut Iter) -> i32 {
        let q = self.config.quality as i32;
        let k_threshold = (8 + (17 - 8) * q / 100) as u32;
        let mut dc = [0u32; 16];
        for k in (0..16).step_by(4) {
            mean16x4(&it.yuv_in, Y_OFF_ENC + k * BPS, &mut dc[k..k + 4]);
        }
        let mut m: u32 = 0;
        let mut m2: u32 = 0;
        for k in 0..16 {
            m = m.wrapping_add(dc[k]);
            m2 = m2.wrapping_add(dc[k].wrapping_mul(dc[k]));
        }
        if k_threshold.wrapping_mul(m2) < m.wrapping_mul(m) {
            self.set_intra16_mode(it, 0);
        } else {
            self.set_intra4_mode(it, &[0; 16]);
        }
        0
    }

    fn mb_analyze_best_uv_mode(&mut self, it: &mut Iter) -> i32 {
        let mut best_alpha = -1;
        let mut smallest_alpha = 0;
        let mut best_mode = 0;
        self.make_chroma8_preds(it);
        for mode in 0..2 {
            let h = collect_histogram(&it.yuv_in, U_OFF_ENC, &it.yuv_p, UV_MODE_OFFSETS[mode], 16, 16 + 4 + 4);
            let alpha = get_alpha(&h);
            if alpha > best_alpha {
                best_alpha = alpha;
            }
            if mode == 0 || alpha < smallest_alpha {
                smallest_alpha = alpha;
                best_mode = mode;
            }
        }
        self.mb_info[it.mb].uv_mode = best_mode as u8;
        best_alpha
    }

    fn mb_analyze(&mut self, it: &mut Iter, alphas: &mut [i32; 256], alpha: &mut i32, uv_alpha: &mut i32) {
        self.set_intra16_mode(it, 0);
        self.mb_info[it.mb].skip = 0;
        self.mb_info[it.mb].segment = 0;
        let mut best_alpha = if self.method <= 1 { self.fast_mb_analyze(it) } else { self.mb_analyze_best_intra16_mode(it) };
        let best_uv_alpha = self.mb_analyze_best_uv_mode(it);
        best_alpha = (3 * best_alpha + best_uv_alpha + 2) >> 2;
        best_alpha = clip(255 - best_alpha, 0, 255);
        alphas[best_alpha as usize] += 1;
        self.mb_info[it.mb].alpha = best_alpha as u8;
        *alpha += best_alpha;
        *uv_alpha += best_uv_alpha;
    }

    fn assign_segments(&mut self, alphas: &[i32; 256]) {
        let nb = self.seg_num_segments.min(NUM_MB_SEGMENTS);
        let mut centers = [0i32; NUM_MB_SEGMENTS];
        let mut weighted_average = 0;
        let mut map = [0usize; 256];
        let mut n = 0usize;
        while n <= 255 && alphas[n] == 0 {
            n += 1;
        }
        let min_a = n as i32;
        let mut n = 255i32;
        while n > min_a && alphas[n as usize] == 0 {
            n -= 1;
        }
        let max_a = n;
        let range_a = max_a - min_a;
        let mut nn = 1;
        for k in 0..nb {
            centers[k] = min_a + (nn * range_a) / (2 * nb as i32);
            nn += 2;
        }
        let mut accum = [0i32; NUM_MB_SEGMENTS];
        let mut dist_accum = [0i32; NUM_MB_SEGMENTS];
        for _ in 0..6 {
            for n in 0..nb {
                accum[n] = 0;
                dist_accum[n] = 0;
            }
            let mut n = 0usize;
            for a in min_a..=max_a {
                if alphas[a as usize] != 0 {
                    while n + 1 < nb && (a - centers[n + 1]).abs() < (a - centers[n]).abs() {
                        n += 1;
                    }
                    map[a as usize] = n;
                    dist_accum[n] += a * alphas[a as usize];
                    accum[n] += alphas[a as usize];
                }
            }
            let mut displaced = 0;
            weighted_average = 0;
            let mut total_weight = 0;
            for n in 0..nb {
                if accum[n] != 0 {
                    let new_center = (dist_accum[n] + accum[n] / 2) / accum[n];
                    displaced += (centers[n] - new_center).abs();
                    centers[n] = new_center;
                    weighted_average += new_center * accum[n];
                    total_weight += accum[n];
                }
            }
            weighted_average = (weighted_average + total_weight / 2) / total_weight;
            if displaced < 5 {
                break;
            }
        }
        for mb in self.mb_info.iter_mut() {
            let alpha = mb.alpha as usize;
            mb.segment = map[alpha] as u8;
            mb.alpha = centers[map[alpha]] as u8;
        }
        // (smoothing needs preprocessing & 1, which is never set here)
        self.set_segment_alphas(&centers, weighted_average);
    }

    fn set_segment_alphas(&mut self, centers: &[i32; NUM_MB_SEGMENTS], mid: i32) {
        let nb = self.seg_num_segments;
        let mut min = centers[0];
        let mut max = centers[0];
        if nb > 1 {
            for n in 0..nb {
                min = min.min(centers[n]);
                max = max.max(centers[n]);
            }
        }
        if max == min {
            max = min + 1;
        }
        for n in 0..nb {
            let alpha = 255 * (centers[n] - mid) / (max - min);
            let beta = 255 * (centers[n] - min) / (max - min);
            self.dqm[n].alpha = clip(alpha, -127, 127);
            self.dqm[n].beta = clip(beta, 0, 255);
        }
    }

    /// `VP8EncAnalyze`.
    fn analyze(&mut self) {
        let do_segments = self.config.emulate_jpeg_size || self.seg_num_segments > 1 || self.method <= 1;
        if do_segments {
            let total_mb = (self.mb_w * self.mb_h) as i32;
            let mut alphas = [0i32; 256];
            let mut alpha = 0;
            let mut uv_alpha = 0;
            let mut it = self.iterator_init();
            loop {
                self.import(&mut it, true);
                self.mb_analyze(&mut it, &mut alphas, &mut alpha, &mut uv_alpha);
                if !self.next(&mut it) {
                    break;
                }
            }
            self.alpha = alpha / total_mb;
            self.uv_alpha = uv_alpha / total_mb;
            self.assign_segments(&alphas);
        } else {
            for mb in self.mb_info.iter_mut() {
                *mb = MBInfo { type_: 1, uv_mode: 0, skip: 0, segment: 0, alpha: 0 };
            }
            self.dqm[0].alpha = 0;
            self.dqm[0].beta = 0;
            self.alpha = 0;
            self.uv_alpha = 0;
        }
    }

    // ---------------------------------------------------------------- quantization setup

    fn setup_matrices(&mut self) {
        let tlambda_scale = if self.method >= 4 { self.config.sns_strength } else { 0 };
        for i in 0..self.seg_num_segments {
            let m = &mut self.dqm[i];
            let q = m.quant;
            m.y1.q[0] = kDcTable[clip(q + self.dq_y1_dc, 0, 127) as usize];
            m.y1.q[1] = kAcTable[clip(q, 0, 127) as usize];
            m.y2.q[0] = kDcTable[clip(q + self.dq_y2_dc, 0, 127) as usize] * 2;
            m.y2.q[1] = kAcTable2[clip(q + self.dq_y2_ac, 0, 127) as usize];
            m.uv.q[0] = kDcTable[clip(q + self.dq_uv_dc, 0, 117) as usize];
            m.uv.q[1] = kAcTable[clip(q + self.dq_uv_ac, 0, 127) as usize];
            let q_i4 = expand_matrix(&mut m.y1, 0);
            let q_i16 = expand_matrix(&mut m.y2, 1);
            let q_uv = expand_matrix(&mut m.uv, 2);
            m.lambda_i4 = (3 * q_i4 * q_i4) >> 7;
            m.lambda_i16 = 3 * q_i16 * q_i16;
            m.lambda_uv = (3 * q_uv * q_uv) >> 6;
            m.lambda_mode = (q_i4 * q_i4) >> 7;
            m.lambda_trellis_i4 = (7 * q_i4 * q_i4) >> 3;
            m.lambda_trellis_i16 = (q_i16 * q_i16) >> 2;
            m.lambda_trellis_uv = (q_uv * q_uv) << 1;
            m.tlambda = (tlambda_scale * q_i4) >> 5;
            for v in [
                &mut m.lambda_i4,
                &mut m.lambda_i16,
                &mut m.lambda_uv,
                &mut m.lambda_mode,
                &mut m.lambda_trellis_i4,
                &mut m.lambda_trellis_i16,
                &mut m.lambda_trellis_uv,
                &mut m.tlambda,
            ] {
                if *v < 1 {
                    *v = 1;
                }
            }
            m.min_disto = 20 * m.y1.q[0] as i32;
            m.max_edge = 0;
            m.i4_penalty = 1000 * q_i4 as i64 * q_i4 as i64;
        }
    }

    fn setup_filter_strength(&mut self) {
        let level0 = 5 * self.config.filter_strength;
        for i in 0..NUM_MB_SEGMENTS {
            let m = &mut self.dqm[i];
            let qstep = (kAcTable[clip(m.quant, 0, 127) as usize] >> 2) as i32;
            let base_strength = filter_strength_from_delta(self.filter_sharpness, qstep);
            let f = base_strength * level0 / (256 + m.beta);
            m.fstrength = if f < 2 {
                0
            } else if f > 63 {
                63
            } else {
                f
            };
        }
        self.filter_level = self.dqm[0].fstrength;
        self.filter_simple = self.config.filter_type == 0;
        self.filter_sharpness = self.config.filter_sharpness;
    }

    fn simplify_segments(&mut self) {
        let mut map = [0usize, 1, 2, 3];
        let num_segments = self.seg_num_segments.min(NUM_MB_SEGMENTS);
        let mut num_final_segments = 1;
        for s1 in 1..num_segments {
            let mut found = false;
            let mut s2 = 0;
            while s2 < num_final_segments {
                if self.dqm[s1].quant == self.dqm[s2].quant && self.dqm[s1].fstrength == self.dqm[s2].fstrength {
                    found = true;
                    break;
                }
                s2 += 1;
            }
            map[s1] = s2;
            if !found {
                if num_final_segments != s1 {
                    self.dqm[num_final_segments] = self.dqm[s1];
                }
                num_final_segments += 1;
            }
        }
        if num_final_segments < num_segments {
            for mb in self.mb_info.iter_mut() {
                mb.segment = map[mb.segment as usize] as u8;
            }
            self.seg_num_segments = num_final_segments;
            for i in num_final_segments..num_segments {
                self.dqm[i] = self.dqm[num_final_segments - 1];
            }
        }
    }

    /// `VP8SetSegmentParams`.
    fn set_segment_params(&mut self, quality: f32) {
        let num_segments = self.seg_num_segments;
        let amp = 0.9 * self.config.sns_strength as f64 / 100.0 / 128.0;
        let q = quality as f64 / 100.0;
        let c_base = if self.config.emulate_jpeg_size {
            quality_to_jpeg_compression(q, self.alpha as f64 / 255.0)
        } else {
            quality_to_compression(q)
        };
        for i in 0..num_segments {
            let expn = 1.0 - amp * self.dqm[i].alpha as f64;
            let c = c_base.powf(expn);
            let qv = (127.0 * (1.0 - c)) as i32;
            self.dqm[i].quant = clip(qv, 0, 127);
        }
        self.base_quant = self.dqm[0].quant;
        for i in num_segments..NUM_MB_SEGMENTS {
            self.dqm[i].quant = self.base_quant;
        }
        let mut dq_uv_ac = (self.uv_alpha - 64) * (6 - (-4)) / (100 - 30);
        dq_uv_ac = dq_uv_ac * self.config.sns_strength / 100;
        dq_uv_ac = clip(dq_uv_ac, -4, 6);
        let mut dq_uv_dc = -4 * self.config.sns_strength / 100;
        dq_uv_dc = clip(dq_uv_dc, -15, 15);
        self.dq_y1_dc = 0;
        self.dq_y2_dc = 0;
        self.dq_y2_ac = 0;
        self.dq_uv_dc = dq_uv_dc;
        self.dq_uv_ac = dq_uv_ac;
        self.setup_filter_strength();
        if num_segments > 1 {
            self.simplify_segments();
        }
        self.setup_matrices();
    }

    // ---------------------------------------------------------------- reconstruction

    fn trellis_quantize_block(&self, input: &mut [i16], out: &mut [i16], ctx0: usize, coeff_type: usize, mtx: &Matrix, lambda: i32) -> i32 {
        #[derive(Clone, Copy, Default)]
        struct Node {
            prev: i8,
            sign: i8,
            level: i16,
        }
        #[derive(Clone, Copy)]
        struct ScoreState {
            score: i64,
            // (n, ctx) pair into the remapped cost tables
            costs: (usize, usize),
        }
        let probas = &self.proba.coeffs[coeff_type];
        let first = if coeff_type == 0 { 1 } else { 0 };
        let mut nodes = [[Node::default(); 2]; 16];
        let mut ss = [[ScoreState { score: 0, costs: (0, 0) }; 2]; 2];
        let mut cur = 0usize;
        let mut prev = 1usize;
        let mut best_path = [-1i32; 3];
        let rd = |rate: i64, dist: i64| rate * lambda as i64 + RD_DISTO_MULT * dist;
        let last_proba = probas[VP8EncBands[first] as usize][ctx0][0];
        let mut last = first as i32 - 1;
        {
            let thresh = mtx.q[1] as i32 * mtx.q[1] as i32 / 4;
            let mut n = 15i32;
            while n >= first as i32 {
                let j = ZIGZAG[n as usize];
                let err = input[j] as i32 * input[j] as i32;
                if err > thresh {
                    last = n;
                    break;
                }
                n -= 1;
            }
            if last < 15 {
                last += 1;
            }
        }
        let cost = bit_cost(false, last_proba) as i64;
        let mut best_score = rd(cost, 0);
        for m in 0..2 {
            let rate = if ctx0 == 0 { bit_cost(true, last_proba) as i64 } else { 0 };
            ss[cur][m].score = rd(rate, 0);
            ss[cur][m].costs = (first, ctx0);
        }
        let mut n = first;
        while n as i32 <= last {
            let j = ZIGZAG[n];
            let q = mtx.q[j] as u32;
            let iq = mtx.iq[j] as u32;
            let b = 0u32 << (QFIX - 8);
            let sign = input[j] < 0;
            let coeff0 = (if sign { -(input[j] as i32) } else { input[j] as i32 }) as u32 + mtx.sharpen[j] as u32;
            let mut level0 = quantdiv(coeff0, iq, b);
            let mut thresh_level = quantdiv(coeff0, iq, 0x80 << (QFIX - 8));
            if thresh_level > MAX_LEVEL {
                thresh_level = MAX_LEVEL;
            }
            if level0 > MAX_LEVEL {
                level0 = MAX_LEVEL;
            }
            std::mem::swap(&mut cur, &mut prev);
            for m in 0..2 {
                let level = level0 + m as i32;
                let ctx = if level > 2 { 2 } else { level as usize };
                let band = VP8EncBands[n + 1] as usize;
                ss[cur][m].costs = (n + 1, ctx);
                if level < 0 || level > thresh_level {
                    ss[cur][m].score = MAX_COST;
                    continue;
                }
                let base_score = {
                    let new_error = coeff0 as i32 - level * q as i32;
                    let delta_error = WEIGHT_TRELLIS[j] as i32 * (new_error * new_error - (coeff0 * coeff0) as i32);
                    rd(0, delta_error as i64)
                };
                let (pn, pc) = ss[prev][0].costs;
                let c = level_cost(self.proba.costs(coeff_type, pn, pc), level) as i64;
                let mut best_cur_score = ss[prev][0].score + rd(c, 0);
                let mut best_prev = 0i32;
                for p in 1..2 {
                    let (pn, pc) = ss[prev][p].costs;
                    let c = level_cost(self.proba.costs(coeff_type, pn, pc), level) as i64;
                    let score = ss[prev][p].score + rd(c, 0);
                    if score < best_cur_score {
                        best_cur_score = score;
                        best_prev = p as i32;
                    }
                }
                best_cur_score += base_score;
                nodes[n][m] = Node { sign: sign as i8, level: level as i16, prev: best_prev as i8 };
                ss[cur][m].score = best_cur_score;
                if level != 0 && best_cur_score < best_score {
                    let last_pos_cost = if n < 15 { bit_cost(false, probas[band][ctx][0]) as i64 } else { 0 };
                    let score = best_cur_score + rd(last_pos_cost, 0);
                    if score < best_score {
                        best_score = score;
                        best_path = [n as i32, m as i32, best_prev];
                    }
                }
            }
            n += 1;
        }
        if coeff_type == 0 {
            input[1..16].fill(0);
            out[1..16].fill(0);
        } else {
            input[..16].fill(0);
            out[..16].fill(0);
        }
        if best_path[0] == -1 {
            return 0;
        }
        let mut nz = 0i32;
        let mut best_node = best_path[1] as usize;
        let mut n = best_path[0];
        nodes[n as usize][best_node].prev = best_path[2] as i8;
        while n >= first as i32 {
            let node = nodes[n as usize][best_node];
            let j = ZIGZAG[n as usize];
            out[n as usize] = if node.sign != 0 { -node.level } else { node.level };
            nz |= node.level as i32;
            input[j] = (out[n as usize] as i32 * mtx.q[j] as i32) as i16;
            best_node = node.prev as usize;
            n -= 1;
        }
        (nz != 0) as i32
    }

    fn reconstruct_intra16(&self, it: &mut Iter, rd: &mut ModeScore, out_is_out2: bool, mode: usize) -> u32 {
        let dqm = &self.dqm[self.mb_info[it.mb].segment as usize];
        let ref_o = I16_MODE_OFFSETS[mode];
        let mut tmp = [[0i16; 16]; 16];
        let mut dc_tmp = [0i16; 16];
        let mut nz: u32 = 0;
        for n in (0..16).step_by(2) {
            let (a, b) = tmp.split_at_mut(n + 1);
            let mut buf = [0i16; 32];
            ftransform2(&it.yuv_in, Y_OFF_ENC + VP8_SCAN[n], &it.yuv_p, ref_o + VP8_SCAN[n], &mut buf);
            a[n].copy_from_slice(&buf[..16]);
            b[0].copy_from_slice(&buf[16..]);
        }
        ftransform_wht(&tmp, &mut dc_tmp);
        nz |= (quantize_block(&mut dc_tmp, &mut rd.y_dc_levels, &dqm.y2) as u32) << 24;
        if it.do_trellis {
            self.nz_to_bytes(it);
            let mut n = 0;
            for y in 0..4 {
                for x in 0..4 {
                    let ctx = (it.top_nz[x] + it.left_nz[y]) as usize;
                    let non_zero = self.trellis_quantize_block(&mut tmp[n], &mut rd.y_ac_levels[n], ctx, 0, &dqm.y1, dqm.lambda_trellis_i16);
                    it.top_nz[x] = non_zero;
                    it.left_nz[y] = non_zero;
                    rd.y_ac_levels[n][0] = 0;
                    nz |= (non_zero as u32) << n;
                    n += 1;
                }
            }
        } else {
            for n in (0..16).step_by(2) {
                tmp[n][0] = 0;
                tmp[n + 1][0] = 0;
                let mut inb = [0i16; 32];
                inb[..16].copy_from_slice(&tmp[n]);
                inb[16..].copy_from_slice(&tmp[n + 1]);
                let mut outb = [0i16; 32];
                nz |= (quantize2blocks(&mut inb, &mut outb, &dqm.y1) as u32) << n;
                tmp[n].copy_from_slice(&inb[..16]);
                tmp[n + 1].copy_from_slice(&inb[16..]);
                rd.y_ac_levels[n].copy_from_slice(&outb[..16]);
                rd.y_ac_levels[n + 1].copy_from_slice(&outb[16..]);
            }
        }
        transform_wht(&dc_tmp, &mut tmp);
        let dst = if out_is_out2 { &mut it.yuv_out2 } else { &mut it.yuv_out };
        for n in (0..16).step_by(2) {
            let mut inb = [0i16; 32];
            inb[..16].copy_from_slice(&tmp[n]);
            inb[16..].copy_from_slice(&tmp[n + 1]);
            itransform(&it.yuv_p, ref_o + VP8_SCAN[n], &inb, dst, Y_OFF_ENC + VP8_SCAN[n], true);
        }
        nz
    }

    /// `ReconstructIntra4` with the source at `src_o` of `yuv_in`; the reconstructed 4x4 block
    /// is returned at offset 0 of a buffer with stride `BPS`.
    fn reconstruct_intra4(&self, it: &Iter, levels: &mut [i16; 16], src_o: usize, mode: usize) -> (i32, [u8; 4 * BPS]) {
        let dqm = &self.dqm[self.mb_info[it.mb].segment as usize];
        let ref_o = I4_MODE_OFFSETS[mode];
        let mut tmp = [0i16; 16];
        ftransform(&it.yuv_in, src_o, &it.yuv_p, ref_o, &mut tmp);
        let nz = if it.do_trellis {
            let x = it.i4 & 3;
            let y = it.i4 >> 2;
            let ctx = (it.top_nz[x] + it.left_nz[y]) as usize;
            self.trellis_quantize_block(&mut tmp, levels, ctx, 3, &dqm.y1, dqm.lambda_trellis_i4)
        } else {
            quantize_block(&mut tmp, levels, &dqm.y1)
        };
        let mut blk = [0u8; 4 * BPS];
        itransform(&it.yuv_p, ref_o, &tmp, &mut blk, 0, false);
        (nz, blk)
    }

    fn correct_dc_values(&self, it: &Iter, mtx: &Matrix, tmp: &mut [[i16; 16]; 8], rd: &mut ModeScore) {
        let top_derr = self.top_derr.as_ref().unwrap();
        for ch in 0..2 {
            let top = top_derr[it.x][ch];
            let left = it.left_derr[ch];
            let c = &mut tmp[ch * 4..ch * 4 + 4];
            c[0][0] = (c[0][0] as i32 + ((7 * top[0] as i32 + 8 * left[0] as i32) >> 3)) as i16;
            let err0 = quantize_single(&mut c[0][0], mtx);
            c[1][0] = (c[1][0] as i32 + ((7 * top[1] as i32 + 8 * err0) >> 3)) as i16;
            let err1 = quantize_single(&mut c[1][0], mtx);
            c[2][0] = (c[2][0] as i32 + ((7 * err0 + 8 * left[1] as i32) >> 3)) as i16;
            let err2 = quantize_single(&mut c[2][0], mtx);
            c[3][0] = (c[3][0] as i32 + ((7 * err1 + 8 * err2) >> 3)) as i16;
            let err3 = quantize_single(&mut c[3][0], mtx);
            rd.derr[ch][0] = err1 as i8;
            rd.derr[ch][1] = err2 as i8;
            rd.derr[ch][2] = err3 as i8;
        }
    }

    fn store_diffusion_errors(&mut self, it: &mut Iter, rd: &ModeScore) {
        let x = it.x;
        let top_derr = self.top_derr.as_mut().unwrap();
        for ch in 0..2 {
            let left1 = ((3 * rd.derr[ch][2] as i32) >> 2) as i8;
            it.left_derr[ch][0] = rd.derr[ch][0];
            it.left_derr[ch][1] = left1;
            top_derr[x][ch][0] = rd.derr[ch][1];
            top_derr[x][ch][1] = (rd.derr[ch][2] as i32 - left1 as i32) as i8;
        }
    }

    fn reconstruct_uv(&self, it: &mut Iter, rd: &mut ModeScore, out_is_out2: bool, mode: usize) -> u32 {
        let dqm = &self.dqm[self.mb_info[it.mb].segment as usize];
        let ref_o = UV_MODE_OFFSETS[mode];
        let mut tmp = [[0i16; 16]; 8];
        let mut nz: u32 = 0;
        for n in (0..8).step_by(2) {
            let mut buf = [0i16; 32];
            ftransform2(&it.yuv_in, U_OFF_ENC + VP8_SCAN_UV[n], &it.yuv_p, ref_o + VP8_SCAN_UV[n], &mut buf);
            tmp[n].copy_from_slice(&buf[..16]);
            tmp[n + 1].copy_from_slice(&buf[16..]);
        }
        if self.top_derr.is_some() {
            self.correct_dc_values(it, &dqm.uv, &mut tmp, rd);
        }
        for n in (0..8).step_by(2) {
            let mut inb = [0i16; 32];
            inb[..16].copy_from_slice(&tmp[n]);
            inb[16..].copy_from_slice(&tmp[n + 1]);
            let mut outb = [0i16; 32];
            nz |= (quantize2blocks(&mut inb, &mut outb, &dqm.uv) as u32) << n;
            tmp[n].copy_from_slice(&inb[..16]);
            tmp[n + 1].copy_from_slice(&inb[16..]);
            rd.uv_levels[n].copy_from_slice(&outb[..16]);
            rd.uv_levels[n + 1].copy_from_slice(&outb[16..]);
        }
        let dst = if out_is_out2 { &mut it.yuv_out2 } else { &mut it.yuv_out };
        for n in (0..8).step_by(2) {
            let mut inb = [0i16; 32];
            inb[..16].copy_from_slice(&tmp[n]);
            inb[16..].copy_from_slice(&tmp[n + 1]);
            itransform(&it.yuv_p, ref_o + VP8_SCAN_UV[n], &inb, dst, U_OFF_ENC + VP8_SCAN_UV[n], true);
        }
        nz << 16
    }

    // ---------------------------------------------------------------- costs

    fn get_cost_luma4(&self, it: &Iter, levels: &[i16; 16]) -> i32 {
        let x = it.i4 & 3;
        let y = it.i4 >> 2;
        let ctx = (it.top_nz[x] + it.left_nz[y]) as usize;
        let res = Residual::new(0, 3, levels);
        self.proba.residual_cost(ctx, &res)
    }

    fn get_cost_luma16(&self, it: &mut Iter, rd: &ModeScore) -> i32 {
        self.nz_to_bytes(it);
        let mut r = 0;
        let res = Residual::new(0, 1, &rd.y_dc_levels);
        r += self.proba.residual_cost((it.top_nz[8] + it.left_nz[8]) as usize, &res);
        for y in 0..4 {
            for x in 0..4 {
                let ctx = (it.top_nz[x] + it.left_nz[y]) as usize;
                let res = Residual::new(1, 0, &rd.y_ac_levels[x + y * 4]);
                r += self.proba.residual_cost(ctx, &res);
                let v = (res.last >= 0) as i32;
                it.top_nz[x] = v;
                it.left_nz[y] = v;
            }
        }
        r
    }

    fn get_cost_uv(&self, it: &mut Iter, rd: &ModeScore) -> i32 {
        self.nz_to_bytes(it);
        let mut r = 0;
        for ch in (0..=2).step_by(2) {
            for y in 0..2 {
                for x in 0..2 {
                    let ctx = (it.top_nz[4 + ch + x] + it.left_nz[4 + ch + y]) as usize;
                    let res = Residual::new(0, 2, &rd.uv_levels[ch * 2 + x + y * 2]);
                    r += self.proba.residual_cost(ctx, &res);
                    let v = (res.last >= 0) as i32;
                    it.top_nz[4 + ch + x] = v;
                    it.left_nz[4 + ch + y] = v;
                }
            }
        }
        r
    }

    // ---------------------------------------------------------------- mode decision

    fn pick_best_intra16(&mut self, it: &mut Iter, rd: &mut ModeScore) {
        let seg = self.mb_info[it.mb].segment as usize;
        let lambda = self.dqm[seg].lambda_i16;
        let tlambda = self.dqm[seg].tlambda;
        let mut is_flat = is_flat_source16(&it.yuv_in, Y_OFF_ENC);
        let mut rd_tmp = ModeScore::new();
        // rd_best and rd_cur are pointers that swap between rd and rd_tmp: track which is best
        let mut best_is_tmp = false;
        rd.mode_i16 = -1;
        for mode in 0..NUM_PRED_MODES {
            let cur: &mut ModeScore = if best_is_tmp { &mut *rd } else { &mut rd_tmp };
            cur.mode_i16 = mode as i32;
            cur.nz = self.reconstruct_intra16(it, cur, true, mode);
            cur.d = sse16x16(&it.yuv_in, Y_OFF_ENC, &it.yuv_out2, Y_OFF_ENC) as i64;
            cur.sd = if tlambda != 0 {
                ((tlambda * tdisto16x16(&it.yuv_in, Y_OFF_ENC, &it.yuv_out2, Y_OFF_ENC, &WEIGHT_Y) + 128) >> 8) as i64
            } else {
                0
            };
            cur.h = VP8FixedCostsI16[mode] as i64;
            cur.r = self.get_cost_luma16(it, cur) as i64;
            if is_flat {
                is_flat = is_flat_fn(&cur.y_ac_levels, 16, FLATNESS_LIMIT_I16);
                if is_flat {
                    cur.d *= 2;
                    cur.sd *= 2;
                }
            }
            cur.set_rd_score(lambda);
            let best_score = if best_is_tmp { rd_tmp.score } else { rd.score };
            let cur_score = if best_is_tmp { rd.score } else { rd_tmp.score };
            if mode == 0 || cur_score < best_score {
                best_is_tmp = !best_is_tmp;
                std::mem::swap(&mut it.yuv_out, &mut it.yuv_out2);
            }
        }
        if best_is_tmp {
            *rd = rd_tmp.clone();
        }
        rd.set_rd_score(self.dqm[seg].lambda_mode);
        self.set_intra16_mode(it, rd.mode_i16 as u8);
        if (rd.nz & 0x100ffff) == 0x1000000 && rd.d > self.dqm[seg].min_disto as i64 {
            let dcs = &rd.y_dc_levels;
            let v0 = (dcs[1] as i32).abs();
            let v1 = (dcs[2] as i32).abs();
            let v2 = (dcs[4] as i32).abs();
            let mut max_v = if v1 > v0 { v1 } else { v0 };
            max_v = if v2 > max_v { v2 } else { max_v };
            if max_v > self.dqm[seg].max_edge {
                self.dqm[seg].max_edge = max_v;
            }
        }
    }

    fn get_cost_mode_i4(&self, it: &Iter, modes: &[u8; 16]) -> &'static [u16; NUM_BMODES] {
        let preds_w = self.preds_w;
        let x = it.i4 & 3;
        let y = it.i4 >> 2;
        let left = if x == 0 { self.preds[it.preds + y * preds_w - 1] } else { modes[it.i4 - 1] };
        let top = if y == 0 { self.preds[it.preds - preds_w + x] } else { modes[it.i4 - 4] };
        &VP8FixedCostsI4[top as usize][left as usize]
    }

    fn pick_best_intra4(&mut self, it: &mut Iter, rd: &mut ModeScore) -> bool {
        let seg = self.mb_info[it.mb].segment as usize;
        let lambda = self.dqm[seg].lambda_i4;
        let tlambda = self.dqm[seg].tlambda;
        let lambda_mode = self.dqm[seg].lambda_mode;
        let mut total_header_bits = 0i32;
        if self.max_i4_header_bits == 0 {
            return false;
        }
        let mut rd_best = ModeScore::new();
        rd_best.init_score();
        rd_best.h = 211;
        rd_best.set_rd_score(lambda_mode);
        self.start_i4(it);
        // best_blocks = yuv_out2 + Y_OFF; tmp_dst starts at yuv_p + I4TMP. Each may point to
        // the other buffer after swaps: true = yuv_p scratch, false = yuv_out2 block.
        loop {
            let src_o = Y_OFF_ENC + VP8_SCAN[it.i4];
            let mode_costs = self.get_cost_mode_i4(it, &rd.modes_i4);
            let best_block_pos = Y_OFF_ENC + VP8_SCAN[it.i4];
            let mut tmp_in_scratch = true; // tmp_dst points to yuv_p+I4TMP
            let mut rd_i4 = ModeScore::new();
            rd_i4.init_score();
            let mut best_mode: i32 = -1;
            Self::make_intra4_preds(it);
            for mode in 0..NUM_BMODES {
                let mut rd_tmp = ModeScore::new();
                let mut tmp_levels = [0i16; 16];
                // reconstruct into tmp_dst
                let (nzv, blk) = self.reconstruct_intra4(it, &mut tmp_levels, src_o, mode);
                if tmp_in_scratch {
                    copy_block(&blk, 0, &mut it.yuv_p, I4TMP, 4, 4);
                } else {
                    copy_block(&blk, 0, &mut it.yuv_out2, best_block_pos, 4, 4);
                }
                let d = sse4x4(&it.yuv_in, src_o, &blk, 0);
                let sd = if tlambda != 0 { (tlambda * tdisto4x4(&it.yuv_in, src_o, &blk, 0, &WEIGHT_Y) + 128) >> 8 } else { 0 };
                rd_tmp.nz = (nzv as u32) << it.i4;
                rd_tmp.d = d as i64;
                rd_tmp.sd = sd as i64;
                rd_tmp.h = mode_costs[mode] as i64;
                if mode > 0 && is_flat(&tmp_levels, 1, FLATNESS_LIMIT_I4) {
                    rd_tmp.r = FLATNESS_PENALTY;
                } else {
                    rd_tmp.r = 0;
                }
                rd_tmp.set_rd_score(lambda);
                if best_mode >= 0 && rd_tmp.score >= rd_i4.score {
                    continue;
                }
                rd_tmp.r += self.get_cost_luma4(it, &tmp_levels) as i64;
                rd_tmp.set_rd_score(lambda);
                if best_mode < 0 || rd_tmp.score < rd_i4.score {
                    rd_i4.copy_score(&rd_tmp);
                    best_mode = mode as i32;
                    tmp_in_scratch = !tmp_in_scratch;
                    rd_best.y_ac_levels[it.i4] = tmp_levels;
                }
            }
            rd_i4.set_rd_score(lambda_mode);
            rd_best.add_score(&rd_i4);
            if rd_best.score >= rd.score {
                return false;
            }
            total_header_bits += rd_i4.h as i32;
            if total_header_bits > self.max_i4_header_bits {
                return false;
            }
            // best_block == scratch when tmp_dst is the out2 block (they were swapped an odd
            // number of times)
            if !tmp_in_scratch {
                // best block lives in yuv_p + I4TMP: copy to best_blocks
                let scratch = std::mem::take(&mut it.yuv_p);
                copy_block(&scratch, I4TMP, &mut it.yuv_out2, best_block_pos, 4, 4);
                it.yuv_p = scratch;
            }
            rd.modes_i4[it.i4] = best_mode as u8;
            let v = (rd_i4.nz != 0) as i32;
            it.top_nz[it.i4 & 3] = v;
            it.left_nz[it.i4 >> 2] = v;
            let out2 = std::mem::take(&mut it.yuv_out2);
            let more = Self::rotate_i4(it, &out2, Y_OFF_ENC);
            it.yuv_out2 = out2;
            if !more {
                break;
            }
        }
        rd.copy_score(&rd_best);
        let modes = rd.modes_i4;
        self.set_intra4_mode(it, &modes);
        std::mem::swap(&mut it.yuv_out, &mut it.yuv_out2);
        rd.y_ac_levels = rd_best.y_ac_levels;
        true
    }

    fn pick_best_uv(&mut self, it: &mut Iter, rd: &mut ModeScore) {
        let seg = self.mb_info[it.mb].segment as usize;
        let lambda = self.dqm[seg].lambda_uv;
        // dst starts at yuv_out, tmp_dst at yuv_out2; after an odd number of swaps dst is out2
        let mut dst_is_out2 = false;
        let mut rd_best = ModeScore::new();
        rd.mode_uv = -1;
        rd_best.init_score();
        for mode in 0..NUM_PRED_MODES {
            let mut rd_uv = ModeScore::new();
            let tmp_is_out2 = !dst_is_out2;
            rd_uv.nz = self.reconstruct_uv(it, &mut rd_uv, tmp_is_out2, mode);
            let tmp_buf = if tmp_is_out2 { &it.yuv_out2 } else { &it.yuv_out };
            rd_uv.d = sse16x8(&it.yuv_in, U_OFF_ENC, tmp_buf, U_OFF_ENC) as i64;
            rd_uv.sd = 0;
            rd_uv.h = VP8FixedCostsUV[mode] as i64;
            rd_uv.r = self.get_cost_uv(it, &rd_uv) as i64;
            if mode > 0 && is_flat_fn8(&rd_uv.uv_levels, FLATNESS_LIMIT_UV) {
                rd_uv.r += FLATNESS_PENALTY * 8;
            }
            rd_uv.set_rd_score(lambda);
            if mode == 0 || rd_uv.score < rd_best.score {
                rd_best.copy_score(&rd_uv);
                rd.mode_uv = mode as i32;
                rd.uv_levels = rd_uv.uv_levels;
                if self.top_derr.is_some() {
                    rd.derr = rd_uv.derr;
                }
                dst_is_out2 = !dst_is_out2;
            }
        }
        self.mb_info[it.mb].uv_mode = rd.mode_uv as u8;
        rd.add_score(&rd_best);
        if dst_is_out2 {
            let out2 = std::mem::take(&mut it.yuv_out2);
            copy_block(&out2, U_OFF_ENC, &mut it.yuv_out, U_OFF_ENC, 16, 8);
            it.yuv_out2 = out2;
        }
        if self.top_derr.is_some() {
            let r = rd.clone();
            self.store_diffusion_errors(it, &r);
        }
    }

    fn simple_quantize(&mut self, it: &mut Iter, rd: &mut ModeScore) {
        let is_i16 = self.mb_info[it.mb].type_ == 1;
        let mut nz: u32 = 0;
        if is_i16 {
            let mode = self.preds[it.preds] as usize;
            nz = self.reconstruct_intra16(it, rd, false, mode);
        } else {
            self.start_i4(it);
            loop {
                let mode = self.preds[it.preds + (it.i4 & 3) + (it.i4 >> 2) * self.preds_w] as usize;
                let src_o = Y_OFF_ENC + VP8_SCAN[it.i4];
                let d = Y_OFF_ENC + VP8_SCAN[it.i4];
                Self::make_intra4_preds(it);
                let mut levels = rd.y_ac_levels[it.i4];
                let (nzv, blk) = self.reconstruct_intra4(it, &mut levels, src_o, mode);
                nz |= (nzv as u32) << it.i4;
                copy_block(&blk, 0, &mut it.yuv_out, d, 4, 4);
                rd.y_ac_levels[it.i4] = levels;
                let out = std::mem::take(&mut it.yuv_out);
                let more = Self::rotate_i4(it, &out, Y_OFF_ENC);
                it.yuv_out = out;
                if !more {
                    break;
                }
            }
        }
        let uv_mode = self.mb_info[it.mb].uv_mode as usize;
        nz |= self.reconstruct_uv(it, rd, false, uv_mode);
        rd.nz = nz;
    }

    fn refine_using_distortion(&mut self, it: &mut Iter, mut try_both_modes: bool, refine_uv_mode: bool, rd: &mut ModeScore) {
        let mut best_score = MAX_COST;
        let mut nz: u32 = 0;
        let mut is_i16 = try_both_modes || self.mb_info[it.mb].type_ == 1;
        let seg = self.mb_info[it.mb].segment as usize;
        let lambda_d_i16: i64 = 106;
        let lambda_d_i4: i64 = 11;
        let lambda_d_uv: i64 = 120;
        let mut score_i4 = self.dqm[seg].i4_penalty;
        let mut i4_bit_sum: i64 = 0;
        let bit_limit = if try_both_modes { self.mb_header_limit } else { MAX_COST };
        if is_i16 {
            let mut best_mode: i32 = -1;
            for mode in 0..NUM_PRED_MODES {
                let score = sse16x16(&it.yuv_in, Y_OFF_ENC, &it.yuv_p, I16_MODE_OFFSETS[mode]) as i64 * RD_DISTO_MULT
                    + VP8FixedCostsI16[mode] as i64 * lambda_d_i16;
                if mode > 0 && VP8FixedCostsI16[mode] as i64 > bit_limit {
                    continue;
                }
                if score < best_score {
                    best_mode = mode as i32;
                    best_score = score;
                }
            }
            if it.x == 0 || it.y == 0 {
                if is_flat_source16(&it.yuv_in, Y_OFF_ENC) {
                    best_mode = if it.x == 0 { 0 } else { 2 };
                    try_both_modes = false;
                }
            }
            self.set_intra16_mode(it, best_mode as u8);
        }
        if try_both_modes || !is_i16 {
            is_i16 = false;
            self.start_i4(it);
            loop {
                let mut best_i4_mode: i32 = -1;
                let mut best_i4_score = MAX_COST;
                let src_o = Y_OFF_ENC + VP8_SCAN[it.i4];
                let mode_costs = self.get_cost_mode_i4(it, &rd.modes_i4);
                Self::make_intra4_preds(it);
                for mode in 0..NUM_BMODES {
                    let score = sse4x4(&it.yuv_in, src_o, &it.yuv_p, I4_MODE_OFFSETS[mode]) as i64 * RD_DISTO_MULT
                        + mode_costs[mode] as i64 * lambda_d_i4;
                    if score < best_i4_score {
                        best_i4_mode = mode as i32;
                        best_i4_score = score;
                    }
                }
                i4_bit_sum += mode_costs[best_i4_mode as usize] as i64;
                rd.modes_i4[it.i4] = best_i4_mode as u8;
                score_i4 += best_i4_score;
                if score_i4 >= best_score || i4_bit_sum > bit_limit {
                    is_i16 = true;
                    break;
                } else {
                    let d = Y_OFF_ENC + VP8_SCAN[it.i4];
                    let mut levels = rd.y_ac_levels[it.i4];
                    let (nzv, blk) = self.reconstruct_intra4(it, &mut levels, src_o, best_i4_mode as usize);
                    nz |= (nzv as u32) << it.i4;
                    copy_block(&blk, 0, &mut it.yuv_out2, d, 4, 4);
                    rd.y_ac_levels[it.i4] = levels;
                }
                let out2 = std::mem::take(&mut it.yuv_out2);
                let more = Self::rotate_i4(it, &out2, Y_OFF_ENC);
                it.yuv_out2 = out2;
                if !more {
                    break;
                }
            }
        }
        if !is_i16 {
            let modes = rd.modes_i4;
            self.set_intra4_mode(it, &modes);
            std::mem::swap(&mut it.yuv_out, &mut it.yuv_out2);
            best_score = score_i4;
        } else {
            let mode = self.preds[it.preds] as usize;
            nz = self.reconstruct_intra16(it, rd, false, mode);
        }
        if refine_uv_mode {
            let mut best_mode: i32 = -1;
            let mut best_uv_score = MAX_COST;
            for mode in 0..NUM_PRED_MODES {
                let score = sse16x8(&it.yuv_in, U_OFF_ENC, &it.yuv_p, UV_MODE_OFFSETS[mode]) as i64 * RD_DISTO_MULT
                    + VP8FixedCostsUV[mode] as i64 * lambda_d_uv;
                if score < best_uv_score {
                    best_mode = mode as i32;
                    best_uv_score = score;
                }
            }
            self.mb_info[it.mb].uv_mode = best_mode as u8;
        }
        let uv_mode = self.mb_info[it.mb].uv_mode as usize;
        nz |= self.reconstruct_uv(it, rd, false, uv_mode);
        rd.nz = nz;
        rd.score = best_score;
    }

    /// `VP8Decimate`.
    fn decimate(&mut self, it: &mut Iter, rd: &mut ModeScore, rd_opt: i32) -> bool {
        let method = self.method;
        rd.init_score();
        self.make_luma16_preds(it);
        self.make_chroma8_preds(it);
        if rd_opt > RD_OPT_NONE {
            it.do_trellis = rd_opt >= RD_OPT_TRELLIS_ALL;
            self.pick_best_intra16(it, rd);
            if method >= 2 {
                self.pick_best_intra4(it, rd);
            }
            self.pick_best_uv(it, rd);
            if rd_opt == RD_OPT_TRELLIS {
                it.do_trellis = true;
                self.simple_quantize(it, rd);
            }
        } else {
            self.refine_using_distortion(it, method >= 2, method >= 1, rd);
        }
        let is_skipped = rd.nz == 0;
        self.mb_info[it.mb].skip = is_skipped as u8;
        is_skipped
    }

    // ---------------------------------------------------------------- frame loops

    fn finalize_skip_proba(&mut self) -> i32 {
        let nb_mbs = (self.mb_w * self.mb_h) as u64;
        let nb_events = self.proba.nb_skip as u64;
        self.proba.skip_proba = if nb_mbs != 0 { ((nb_mbs - nb_events) * 255 / nb_mbs) as u8 } else { 255 };
        self.proba.use_skip_proba = self.proba.skip_proba < 250;
        let mut size = 256;
        if self.proba.use_skip_proba {
            size += nb_events as i32 * bit_cost(true, self.proba.skip_proba)
                + (nb_mbs - nb_events) as i32 * bit_cost(false, self.proba.skip_proba);
            size += 8 * 256;
        }
        size
    }

    fn finalize_token_probas(&mut self) -> i32 {
        let proba = &mut *self.proba;
        let mut has_changed = false;
        let mut size = 0;
        for t in 0..NUM_TYPES {
            for b in 0..NUM_BANDS {
                for c in 0..NUM_CTX {
                    for p in 0..NUM_PROBAS {
                        let stats = proba.stats[t][b][c][p];
                        let nb = (stats & 0xffff) as i32;
                        let total = ((stats >> 16) & 0xffff) as i32;
                        let update_proba = VP8CoeffsUpdateProba[t][b][c][p];
                        let old_p = VP8CoeffsProba0[t][b][c][p];
                        let new_p = if nb != 0 { (255 - nb * 255 / total) as u8 } else { 255 };
                        let branch = |pr: u8| nb * bit_cost(true, pr) + (total - nb) * bit_cost(false, pr);
                        let old_cost = branch(old_p) + bit_cost(false, update_proba);
                        let new_cost = branch(new_p) + bit_cost(true, update_proba) + 8 * 256;
                        let use_new_p = old_cost > new_cost;
                        size += bit_cost(use_new_p, update_proba);
                        if use_new_p {
                            proba.coeffs[t][b][c][p] = new_p;
                            has_changed |= new_p != old_p;
                            size += 8 * 256;
                        } else {
                            proba.coeffs[t][b][c][p] = old_p;
                        }
                    }
                }
            }
        }
        proba.dirty = has_changed;
        size
    }

    fn set_segment_probas(&mut self) {
        let mut p = [0i32; NUM_MB_SEGMENTS];
        for mb in &self.mb_info {
            p[mb.segment as usize] += 1;
        }
        if self.seg_num_segments > 1 {
            let get_proba = |a: i32, b: i32| -> u8 {
                let total = a + b;
                if total == 0 {
                    255
                } else {
                    ((255 * a + total / 2) / total) as u8
                }
            };
            let probas = [get_proba(p[0] + p[1], p[2] + p[3]), get_proba(p[0], p[1]), get_proba(p[2], p[3])];
            self.proba.segments = probas;
            self.seg_update_map = probas[0] != 255 || probas[1] != 255 || probas[2] != 255;
            if !self.seg_update_map {
                for mb in self.mb_info.iter_mut() {
                    mb.segment = 0;
                }
            }
            self.seg_size = p[0] * (bit_cost(false, probas[0]) + bit_cost(false, probas[1]))
                + p[1] * (bit_cost(false, probas[0]) + bit_cost(true, probas[1]))
                + p[2] * (bit_cost(true, probas[0]) + bit_cost(false, probas[2]))
                + p[3] * (bit_cost(true, probas[0]) + bit_cost(true, probas[2]));
        } else {
            self.seg_update_map = false;
            self.seg_size = 0;
        }
    }

    fn set_loop_params(&mut self, q: f32) {
        let q = q.clamp(0.0, 100.0);
        self.set_segment_params(q);
        self.set_segment_probas();
        self.proba.calculate_level_costs();
        self.proba.nb_skip = 0;
    }

    fn reset_token_stats(&mut self) {
        self.proba.stats = [[[[0; NUM_PROBAS]; NUM_CTX]; NUM_BANDS]; NUM_TYPES];
    }

    fn record_residuals(&mut self, it: &mut Iter, rd: &ModeScore) {
        self.nz_to_bytes(it);
        let i16 = self.mb_info[it.mb].type_ == 1;
        let ac_first;
        let ac_type;
        if i16 {
            let res = Residual::new(0, 1, &rd.y_dc_levels);
            let v = self.proba.record_coeffs((it.top_nz[8] + it.left_nz[8]) as usize, &res);
            it.top_nz[8] = v;
            it.left_nz[8] = v;
            ac_first = 1;
            ac_type = 0;
        } else {
            ac_first = 0;
            ac_type = 3;
        }
        for y in 0..4 {
            for x in 0..4 {
                let ctx = (it.top_nz[x] + it.left_nz[y]) as usize;
                let res = Residual::new(ac_first, ac_type, &rd.y_ac_levels[x + y * 4]);
                let v = self.proba.record_coeffs(ctx, &res);
                it.top_nz[x] = v;
                it.left_nz[y] = v;
            }
        }
        for ch in (0..=2).step_by(2) {
            for y in 0..2 {
                for x in 0..2 {
                    let ctx = (it.top_nz[4 + ch + x] + it.left_nz[4 + ch + y]) as usize;
                    let res = Residual::new(0, 2, &rd.uv_levels[ch * 2 + x + y * 2]);
                    let v = self.proba.record_coeffs(ctx, &res);
                    it.top_nz[4 + ch + x] = v;
                    it.left_nz[4 + ch + y] = v;
                }
            }
        }
        self.bytes_to_nz(it);
    }

    fn add_token(&mut self, bit: bool, proba_idx: u32, t: usize, b: usize, c: usize, p: usize) -> bool {
        self.tokens.push(((bit as u16) << 15) | proba_idx as u16);
        record_stats(bit, &mut self.proba.stats[t][b][c][p]);
        bit
    }

    fn add_constant_token(&mut self, bit: bool, proba: u8) {
        self.tokens.push(((bit as u16) << 15) | FIXED_PROBA_BIT | proba as u16);
    }

    /// `VP8RecordCoeffTokens`.
    fn record_coeff_tokens(&mut self, ctx: usize, res: &Residual) -> i32 {
        let coeffs = res.coeffs;
        let t = res.coeff_type;
        let last = res.last;
        let mut n = res.first;
        let mut band = n;
        let mut c = ctx;
        let mut base_id = token_id(t, n, ctx);
        if !self.add_token(last >= 0, base_id, t, band, c, 0) {
            return 0;
        }
        while n < 16 {
            let cv = coeffs[n] as i32;
            n += 1;
            let sign = cv < 0;
            let v = cv.unsigned_abs();
            if !self.add_token(v != 0, base_id + 1, t, band, c, 1) {
                band = VP8EncBands[n] as usize;
                c = 0;
                base_id = token_id(t, band, 0);
                continue;
            }
            if !self.add_token(v > 1, base_id + 2, t, band, c, 2) {
                band = VP8EncBands[n] as usize;
                c = 1;
                base_id = token_id(t, band, 1);
            } else {
                if !self.add_token(v > 4, base_id + 3, t, band, c, 3) {
                    if self.add_token(v != 2, base_id + 4, t, band, c, 4) {
                        self.add_token(v == 4, base_id + 5, t, band, c, 5);
                    }
                } else if !self.add_token(v > 10, base_id + 6, t, band, c, 6) {
                    if !self.add_token(v > 6, base_id + 7, t, band, c, 7) {
                        self.add_constant_token(v == 6, 159);
                    } else {
                        self.add_constant_token(v >= 9, 165);
                        self.add_constant_token(v & 1 == 0, 145);
                    }
                } else {
                    let mut residue = v - 3;
                    let (mut mask, tab): (u32, &[u8]) = if residue < (8 << 1) {
                        self.add_token(false, base_id + 8, t, band, c, 8);
                        self.add_token(false, base_id + 9, t, band, c, 9);
                        residue -= 8 << 0;
                        (1 << 2, &CAT3)
                    } else if residue < (8 << 2) {
                        self.add_token(false, base_id + 8, t, band, c, 8);
                        self.add_token(true, base_id + 9, t, band, c, 9);
                        residue -= 8 << 1;
                        (1 << 3, &CAT4)
                    } else if residue < (8 << 3) {
                        self.add_token(true, base_id + 8, t, band, c, 8);
                        self.add_token(false, base_id + 10, t, band, c, 9);
                        residue -= 8 << 2;
                        (1 << 4, &CAT5)
                    } else {
                        self.add_token(true, base_id + 8, t, band, c, 8);
                        self.add_token(true, base_id + 10, t, band, c, 9);
                        residue -= 8 << 3;
                        (1 << 10, &CAT6)
                    };
                    let mut k = 0;
                    while mask != 0 {
                        self.add_constant_token(residue & mask != 0, tab[k]);
                        k += 1;
                        mask >>= 1;
                    }
                }
                band = VP8EncBands[n] as usize;
                c = 2;
                base_id = token_id(t, band, 2);
            }
            self.add_constant_token(sign, 128);
            if n == 16 || !self.add_token(n as i32 <= last, base_id, t, band, c, 0) {
                return 1;
            }
        }
        1
    }

    fn record_tokens(&mut self, it: &mut Iter, rd: &ModeScore) {
        self.nz_to_bytes(it);
        let (ac_first, ac_type) = if self.mb_info[it.mb].type_ == 1 {
            let ctx = (it.top_nz[8] + it.left_nz[8]) as usize;
            let res = Residual::new(0, 1, &rd.y_dc_levels);
            let v = self.record_coeff_tokens(ctx, &res);
            it.top_nz[8] = v;
            it.left_nz[8] = v;
            (1, 0)
        } else {
            (0, 3)
        };
        for y in 0..4 {
            for x in 0..4 {
                let ctx = (it.top_nz[x] + it.left_nz[y]) as usize;
                let res = Residual::new(ac_first, ac_type, &rd.y_ac_levels[x + y * 4]);
                let v = self.record_coeff_tokens(ctx, &res);
                it.top_nz[x] = v;
                it.left_nz[y] = v;
            }
        }
        for ch in (0..=2).step_by(2) {
            for y in 0..2 {
                for x in 0..2 {
                    let ctx = (it.top_nz[4 + ch + x] + it.left_nz[4 + ch + y]) as usize;
                    let res = Residual::new(0, 2, &rd.uv_levels[ch * 2 + x + y * 2]);
                    let v = self.record_coeff_tokens(ctx, &res);
                    it.top_nz[4 + ch + x] = v;
                    it.left_nz[4 + ch + y] = v;
                }
            }
        }
        self.bytes_to_nz(it);
    }

    fn put_coeffs(bw: &mut BitWriter, proba: &EncProba, ctx: usize, res: &Residual) -> i32 {
        let t = res.coeff_type;
        let mut n = res.first;
        let mut p: &[u8; NUM_PROBAS] = &proba.coeffs[t][n][ctx];
        if !bw.put_bit(res.last >= 0, p[0] as i32) {
            return 0;
        }
        while n < 16 {
            let c = res.coeffs[n] as i32;
            n += 1;
            let sign = c < 0;
            let mut v = c.abs();
            if !bw.put_bit(v != 0, p[1] as i32) {
                p = &proba.coeffs[t][VP8EncBands[n] as usize][0];
                continue;
            }
            if !bw.put_bit(v > 1, p[2] as i32) {
                p = &proba.coeffs[t][VP8EncBands[n] as usize][1];
            } else {
                if !bw.put_bit(v > 4, p[3] as i32) {
                    if bw.put_bit(v != 2, p[4] as i32) {
                        bw.put_bit(v == 4, p[5] as i32);
                    }
                } else if !bw.put_bit(v > 10, p[6] as i32) {
                    if !bw.put_bit(v > 6, p[7] as i32) {
                        bw.put_bit(v == 6, 159);
                    } else {
                        bw.put_bit(v >= 9, 165);
                        bw.put_bit(v & 1 == 0, 145);
                    }
                } else {
                    let (mut mask, tab): (i32, &[u8]) = if v < 3 + (8 << 1) {
                        bw.put_bit(false, p[8] as i32);
                        bw.put_bit(false, p[9] as i32);
                        v -= 3 + (8 << 0);
                        (1 << 2, &CAT3)
                    } else if v < 3 + (8 << 2) {
                        bw.put_bit(false, p[8] as i32);
                        bw.put_bit(true, p[9] as i32);
                        v -= 3 + (8 << 1);
                        (1 << 3, &CAT4)
                    } else if v < 3 + (8 << 3) {
                        bw.put_bit(true, p[8] as i32);
                        bw.put_bit(false, p[10] as i32);
                        v -= 3 + (8 << 2);
                        (1 << 4, &CAT5)
                    } else {
                        bw.put_bit(true, p[8] as i32);
                        bw.put_bit(true, p[10] as i32);
                        v -= 3 + (8 << 3);
                        (1 << 10, &CAT6)
                    };
                    let mut k = 0;
                    while mask != 0 {
                        bw.put_bit(v & mask != 0, tab[k] as i32);
                        k += 1;
                        mask >>= 1;
                    }
                }
                p = &proba.coeffs[t][VP8EncBands[n] as usize][2];
            }
            bw.put_bit_uniform(sign);
            if n == 16 || !bw.put_bit(n as i32 <= res.last, p[0] as i32) {
                return 1;
            }
        }
        1
    }

    fn code_residuals(&mut self, it: &mut Iter, rd: &ModeScore) {
        self.nz_to_bytes(it);
        let i16 = self.mb_info[it.mb].type_ == 1;
        let part = 0; // y & (num_parts - 1) with num_parts == 1 unless partitions are set
        let part = part | (it.y & (self.num_parts - 1));
        let mut bw = std::mem::take(&mut self.parts[part]);
        let (ac_first, ac_type) = if i16 {
            let res = Residual::new(0, 1, &rd.y_dc_levels);
            let v = Self::put_coeffs(&mut bw, &self.proba, (it.top_nz[8] + it.left_nz[8]) as usize, &res);
            it.top_nz[8] = v;
            it.left_nz[8] = v;
            (1, 0)
        } else {
            (0, 3)
        };
        for y in 0..4 {
            for x in 0..4 {
                let ctx = (it.top_nz[x] + it.left_nz[y]) as usize;
                let res = Residual::new(ac_first, ac_type, &rd.y_ac_levels[x + y * 4]);
                let v = Self::put_coeffs(&mut bw, &self.proba, ctx, &res);
                it.top_nz[x] = v;
                it.left_nz[y] = v;
            }
        }
        for ch in (0..=2).step_by(2) {
            for y in 0..2 {
                for x in 0..2 {
                    let ctx = (it.top_nz[4 + ch + x] + it.left_nz[4 + ch + y]) as usize;
                    let res = Residual::new(0, 2, &rd.uv_levels[ch * 2 + x + y * 2]);
                    let v = Self::put_coeffs(&mut bw, &self.proba, ctx, &res);
                    it.top_nz[4 + ch + x] = v;
                    it.left_nz[4 + ch + y] = v;
                }
            }
        }
        self.parts[part] = bw;
        self.bytes_to_nz(it);
    }

    fn pre_loop_initialize(&mut self) {
        self.parts = (0..self.num_parts).map(|_| BitWriter::new()).collect();
    }

    fn post_loop_finalize(&mut self) {
        for p in self.parts.iter_mut() {
            p.finish();
        }
        self.adjust_filter_strength();
    }

    fn adjust_filter_strength(&mut self) {
        // (autofilter is off: no lf_stats)
        if self.config.filter_strength > 0 {
            let mut max_level = 0;
            for s in 0..NUM_MB_SEGMENTS {
                let dqm = &mut self.dqm[s];
                let delta = (dqm.max_edge * dqm.y2.q[1] as i32) >> 3;
                let level = filter_strength_from_delta(self.filter_sharpness, delta);
                if level > dqm.fstrength {
                    dqm.fstrength = level;
                }
                if max_level < dqm.fstrength {
                    max_level = dqm.fstrength;
                }
            }
            self.filter_level = max_level;
        }
    }

    fn one_stat_pass(&mut self, rd_opt: i32, mut nb_mbs: i32, q: f32) -> u64 {
        let mut it = self.iterator_init();
        self.set_loop_params(q);
        let mut size_p0: u64 = 0;
        loop {
            let mut info = ModeScore::new();
            self.import(&mut it, false);
            if self.decimate(&mut it, &mut info, rd_opt) {
                self.proba.nb_skip += 1;
            }
            self.record_residuals(&mut it, &info);
            size_p0 += info.h as u64;
            self.save_boundary(&mut it);
            if !(self.next(&mut it) && {
                nb_mbs -= 1;
                nb_mbs > 0
            }) {
                break;
            }
        }
        size_p0 += self.seg_size as u64;
        size_p0
    }

    fn stat_loop(&mut self) {
        let method = self.method;
        let fast_probe = method == 0 || method == 3;
        let mut num_pass_left = self.config.pass;
        let rd_opt = if method >= 3 { RD_OPT_BASIC } else { RD_OPT_NONE };
        let mut nb_mbs = (self.mb_w * self.mb_h) as i32;
        let q = self.config.quality.clamp(self.config.qmin as f32, self.config.qmax as f32);
        let dq: f32 = 10.0;
        self.reset_token_stats();
        if fast_probe {
            if method == 3 {
                nb_mbs = if nb_mbs > 200 { nb_mbs >> 1 } else { 100 };
            } else {
                nb_mbs = if nb_mbs > 200 { nb_mbs >> 2 } else { 50 };
            }
        }
        while num_pass_left > 0 {
            num_pass_left -= 1;
            let is_last_pass = dq.abs() <= 0.4 || num_pass_left == 0 || self.max_i4_header_bits == 0;
            let size_p0 = self.one_stat_pass(rd_opt, nb_mbs, q);
            if size_p0 == 0 {
                // StatLoop treats this as an error and returns before the probabilities are
                // finalized; VP8EncLoop ignores the result (with RD_OPT_NONE no header bits are
                // counted, so this happens whenever the segment map costs nothing).
                return;
            }
            if self.max_i4_header_bits > 0 && size_p0 > PARTITION0_SIZE_LIMIT {
                num_pass_left += 1;
                self.max_i4_header_bits >>= 1;
                continue;
            }
            if is_last_pass {
                break;
            }
        }
        self.finalize_skip_proba();
        self.finalize_token_probas();
        self.proba.calculate_level_costs();
    }

    /// `VP8EncLoop`.
    fn enc_loop(&mut self) {
        self.pre_loop_initialize();
        self.stat_loop();
        let mut it = self.iterator_init();
        loop {
            let mut info = ModeScore::new();
            let dont_use_skip = !self.proba.use_skip_proba;
            let rd_opt = self.rd_opt_level;
            self.import(&mut it, false);
            if !self.decimate(&mut it, &mut info, rd_opt) || dont_use_skip {
                self.code_residuals(&mut it, &info);
            } else {
                // ResetAfterSkip
                if self.mb_info[it.mb].type_ == 1 {
                    self.nz[it.nz] = 0;
                    it.left_nz[8] = 0;
                } else {
                    self.nz[it.nz] &= 1 << 24;
                }
            }
            self.save_boundary(&mut it);
            if !self.next(&mut it) {
                break;
            }
        }
        self.post_loop_finalize();
    }

    /// `VP8EncTokenLoop` (one pass, no size or PSNR target).
    fn token_loop(&mut self) {
        let mut max_count = ((self.mb_w * self.mb_h) >> 3) as i32;
        let mut num_pass_left = self.config.pass;
        let rd_opt = self.rd_opt_level;
        let q = self.config.quality.clamp(self.config.qmin as f32, self.config.qmax as f32);
        let dq: f32 = 10.0;
        self.pre_loop_initialize();
        if max_count < 96 {
            max_count = 96;
        }
        while num_pass_left > 0 {
            num_pass_left -= 1;
            let is_last_pass = dq.abs() <= 0.4 || num_pass_left == 0 || self.max_i4_header_bits == 0;
            let mut size_p0: u64 = 0;
            let mut cnt = max_count;
            let mut it = self.iterator_init();
            self.set_loop_params(q);
            if is_last_pass {
                self.reset_token_stats();
            }
            self.tokens.clear();
            loop {
                let mut info = ModeScore::new();
                self.import(&mut it, false);
                cnt -= 1;
                if cnt < 0 {
                    self.finalize_token_probas();
                    self.proba.calculate_level_costs();
                    cnt = max_count;
                }
                self.decimate(&mut it, &mut info, rd_opt);
                self.record_tokens(&mut it, &info);
                size_p0 += info.h as u64;
                self.save_boundary(&mut it);
                if !self.next(&mut it) {
                    break;
                }
            }
            size_p0 += self.seg_size as u64;
            if self.max_i4_header_bits > 0 && size_p0 > PARTITION0_SIZE_LIMIT {
                num_pass_left += 1;
                self.max_i4_header_bits >>= 1;
                continue;
            }
            if is_last_pass {
                break;
            }
        }
        self.finalize_token_probas();
        // VP8EmitTokens
        let mut bw = std::mem::take(&mut self.parts[0]);
        let probas: &[u8] = as_flat(&self.proba.coeffs);
        for &token in &self.tokens {
            let bit = (token >> 15) & 1 != 0;
            if token & FIXED_PROBA_BIT != 0 {
                bw.put_bit(bit, (token & 0xff) as i32);
            } else {
                bw.put_bit(bit, probas[(token & 0x3fff) as usize] as i32);
            }
        }
        self.parts[0] = bw;
        self.post_loop_finalize();
    }

    // ---------------------------------------------------------------- syntax

    fn put_segment_header(&mut self) {
        let bw = &mut self.bw;
        if bw.put_bit_uniform(self.seg_num_segments > 1) {
            bw.put_bit_uniform(self.seg_update_map);
            if bw.put_bit_uniform(true) {
                bw.put_bit_uniform(true);
                for s in 0..NUM_MB_SEGMENTS {
                    bw.put_signed_bits(self.dqm[s].quant, 7);
                }
                for s in 0..NUM_MB_SEGMENTS {
                    bw.put_signed_bits(self.dqm[s].fstrength, 6);
                }
            }
            if self.seg_update_map {
                for s in 0..3 {
                    if bw.put_bit_uniform(self.proba.segments[s] != 255) {
                        bw.put_bits(self.proba.segments[s] as u32, 8);
                    }
                }
            }
        }
    }

    fn put_filter_header(&mut self) {
        let bw = &mut self.bw;
        let use_lf_delta = self.i4x4_lf_delta != 0;
        bw.put_bit_uniform(self.filter_simple);
        bw.put_bits(self.filter_level as u32, 6);
        bw.put_bits(self.filter_sharpness as u32, 3);
        if bw.put_bit_uniform(use_lf_delta) {
            let need_update = self.i4x4_lf_delta != 0;
            if bw.put_bit_uniform(need_update) {
                bw.put_bits(0, 4);
                bw.put_signed_bits(self.i4x4_lf_delta, 6);
                bw.put_bits(0, 3);
            }
        }
    }

    fn write_probas(&mut self) {
        let bw = &mut self.bw;
        for t in 0..NUM_TYPES {
            for b in 0..NUM_BANDS {
                for c in 0..NUM_CTX {
                    for p in 0..NUM_PROBAS {
                        let p0 = self.proba.coeffs[t][b][c][p];
                        let update = p0 != VP8CoeffsProba0[t][b][c][p];
                        if bw.put_bit(update, VP8CoeffsUpdateProba[t][b][c][p] as i32) {
                            bw.put_bits(p0 as u32, 8);
                        }
                    }
                }
            }
        }
        if bw.put_bit_uniform(self.proba.use_skip_proba) {
            bw.put_bits(self.proba.skip_proba as u32, 8);
        }
    }

    fn code_intra_modes(&mut self) {
        let mut it = self.new_iter();
        loop {
            let mb = self.mb_info[it.mb];
            let preds = it.preds;
            let bw = &mut self.bw;
            if self.seg_update_map {
                let s = mb.segment;
                let p = &self.proba.segments;
                if bw.put_bit(s >= 2, p[0] as i32) {
                    bw.put_bit(s & 1 != 0, p[2] as i32);
                } else {
                    bw.put_bit(s & 1 != 0, p[1] as i32);
                }
            }
            if self.proba.use_skip_proba {
                bw.put_bit(mb.skip != 0, self.proba.skip_proba as i32);
            }
            if bw.put_bit(mb.type_ != 0, 145) {
                let mode = self.preds[preds];
                // PutI16Mode: TM_PRED = 1, V_PRED = 2, H_PRED = 3
                if bw.put_bit(mode == 1 || mode == 3, 156) {
                    bw.put_bit(mode == 1, 128);
                } else {
                    bw.put_bit(mode == 2, 163);
                }
            } else {
                let preds_w = self.preds_w;
                let mut top_pred = preds - preds_w;
                let mut row = preds;
                for _ in 0..4 {
                    let mut left = self.preds[row - 1];
                    for x in 0..4 {
                        let probas = &kBModesProba[self.preds[top_pred + x] as usize][left as usize];
                        left = put_i4_mode(bw, self.preds[row + x], probas);
                    }
                    top_pred = row;
                    row += preds_w;
                }
            }
            let uv_mode = mb.uv_mode;
            if bw.put_bit(uv_mode != 0, 142) {
                if bw.put_bit(uv_mode != 2, 114) {
                    bw.put_bit(uv_mode != 3, 183);
                }
            }
            if !self.next(&mut it) {
                break;
            }
        }
    }

    fn generate_partition0(&mut self) {
        self.bw = BitWriter::new();
        self.bw.put_bit_uniform(false);
        self.bw.put_bit_uniform(false);
        self.put_segment_header();
        self.put_filter_header();
        let np = match self.num_parts {
            8 => 3,
            4 => 2,
            2 => 1,
            _ => 0,
        };
        self.bw.put_bits(np, 2);
        // PutQuant
        let bw = &mut self.bw;
        bw.put_bits(self.base_quant as u32, 7);
        bw.put_signed_bits(self.dq_y1_dc, 4);
        bw.put_signed_bits(self.dq_y2_dc, 4);
        bw.put_signed_bits(self.dq_y2_ac, 4);
        bw.put_signed_bits(self.dq_uv_dc, 4);
        bw.put_signed_bits(self.dq_uv_ac, 4);
        bw.put_bit_uniform(false);
        self.write_probas();
        self.code_intra_modes();
        self.bw.finish();
    }
}

fn put_i4_mode(bw: &mut BitWriter, mode: u8, prob: &[u8; 9]) -> u8 {
    // B_DC_PRED 0, B_TM_PRED 1, B_VE_PRED 2, B_HE_PRED 3, B_RD_PRED 4, B_VR_PRED 5,
    // B_LD_PRED 6, B_VL_PRED 7, B_HD_PRED 8, B_HU_PRED 9
    if bw.put_bit(mode != 0, prob[0] as i32) {
        if bw.put_bit(mode != 1, prob[1] as i32) {
            if bw.put_bit(mode != 2, prob[2] as i32) {
                if !bw.put_bit(mode >= 6, prob[3] as i32) {
                    if bw.put_bit(mode != 3, prob[4] as i32) {
                        bw.put_bit(mode != 4, prob[5] as i32);
                    }
                } else if bw.put_bit(mode != 6, prob[6] as i32) {
                    if bw.put_bit(mode != 7, prob[7] as i32) {
                        bw.put_bit(mode != 8, prob[8] as i32);
                    }
                }
            }
        }
    }
    mode
}

fn as_flat(coeffs: &[ProbaArray; NUM_TYPES]) -> &[u8] {
    // [[[[u8; 11]; 3]; 8]; 4] is contiguous
    let len = NUM_TYPES * NUM_BANDS * NUM_CTX * NUM_PROBAS;
    let ptr = coeffs.as_ptr() as *const u8;
    // SAFETY: a nested array of u8 has no padding and is laid out contiguously.
    unsafe { std::slice::from_raw_parts(ptr, len) }
}

fn is_flat_fn(levels: &[[i16; 16]; 16], num_blocks: usize, thresh: i32) -> bool {
    let mut score = 0;
    for b in levels.iter().take(num_blocks) {
        for &l in &b[1..16] {
            score += (l != 0) as i32;
            if score > thresh {
                return false;
            }
        }
    }
    true
}

fn is_flat_fn8(levels: &[[i16; 16]; 8], thresh: i32) -> bool {
    let mut score = 0;
    for b in levels.iter() {
        for &l in &b[1..16] {
            score += (l != 0) as i32;
            if score > thresh {
                return false;
            }
        }
    }
    true
}

fn quantize_single(v: &mut i16, mtx: &Matrix) -> i32 {
    let mut vv = *v as i32;
    let sign = vv < 0;
    if sign {
        vv = -vv;
    }
    if vv > mtx.zthresh[0] as i32 {
        let qv = quantdiv(vv as u32, mtx.iq[0] as u32, mtx.bias[0]) * mtx.q[0] as i32;
        let err = vv - qv;
        *v = if sign { -qv } else { qv } as i16;
        return (if sign { -err } else { err }) >> 1;
    }
    *v = 0;
    (if sign { -vv } else { vv }) >> 1
}

fn get_alpha(h: &Histogram) -> i32 {
    if h.max_value > 1 {
        2 * 255 * h.last_non_zero / h.max_value
    } else {
        0
    }
}

fn expand_matrix(m: &mut Matrix, type_: usize) -> i32 {
    for i in 0..2 {
        let is_ac = i > 0;
        let bias = BIAS_MATRICES[type_][is_ac as usize];
        m.iq[i] = ((1 << QFIX) / m.q[i] as u32) as u16;
        m.bias[i] = bias << (QFIX - 8);
        m.zthresh[i] = ((1 << QFIX) - 1 - m.bias[i]) / m.iq[i] as u32;
    }
    for i in 2..16 {
        m.q[i] = m.q[1];
        m.iq[i] = m.iq[1];
        m.bias[i] = m.bias[1];
        m.zthresh[i] = m.zthresh[1];
    }
    let mut sum = 0i32;
    for i in 0..16 {
        if type_ == 0 {
            m.sharpen[i] = ((FREQ_SHARPENING[i] as u32 * m.q[i] as u32) >> SHARPEN_BITS) as u16;
        } else {
            m.sharpen[i] = 0;
        }
        sum += m.q[i] as i32;
    }
    (sum + 8) >> 4
}

fn filter_strength_from_delta(sharpness: i32, delta: i32) -> i32 {
    let pos = if delta < 64 { delta } else { 63 };
    kLevelsFromDelta[sharpness as usize][pos as usize] as i32
}

fn quality_to_compression(c: f64) -> f64 {
    let linear_c = if c < 0.75 { c * (2.0 / 3.0) } else { 2.0 * c - 1.0 };
    linear_c.powf(1.0 / 3.0)
}

fn quality_to_jpeg_compression(c: f64, alpha: f64) -> f64 {
    let amin = 0.30;
    let amax = 0.85;
    let exp_min = 0.4;
    let exp_max = 0.9;
    let slope = (exp_min - exp_max) / (amax - amin);
    let expn = if alpha > amax {
        exp_min
    } else if alpha < amin {
        exp_max
    } else {
        exp_max + slope * (alpha - amin)
    };
    c.powf(expn)
}

fn import_block(src: &[u8], so: usize, src_stride: usize, dst: &mut [u8], d: usize, w: usize, h: usize, size: usize) {
    for i in 0..h {
        let row = d + i * BPS;
        dst[row..row + w].copy_from_slice(&src[so + i * src_stride..so + i * src_stride + w]);
        if w < size {
            let v = dst[row + w - 1];
            dst[row + w..row + size].fill(v);
        }
    }
    for i in h..size {
        let row = d + i * BPS;
        let (a, b) = dst.split_at_mut(row);
        b[..size].copy_from_slice(&a[row - BPS..row - BPS + size]);
    }
}

fn import_line(src: &[u8], so: usize, src_stride: usize, dst: &mut [u8], len: usize, total_len: usize) {
    for i in 0..len {
        dst[i] = src[so + i * src_stride];
    }
    for i in len..total_len {
        dst[i] = dst[len - 1];
    }
}

/// Encodes the YUV picture; returns partition 0, the token partitions and the chunk layout
/// pieces as `VP8EncWrite` emits them (without the RIFF/VP8X/ALPH headers).
pub(super) struct Vp8Output {
    pub profile: i32,
    pub part0: Vec<u8>,
    pub parts: Vec<Vec<u8>>,
}

pub(super) fn encode_vp8(config: &Config, pic: &YuvPicture) -> Vp8Output {
    let mut enc = Encoder::new(config, pic);
    enc.analyze();
    if !enc.use_tokens {
        enc.enc_loop();
    } else {
        enc.token_loop();
    }
    enc.generate_partition0();
    Vp8Output { profile: enc.profile, part0: std::mem::take(&mut enc.bw.buf), parts: enc.parts.iter_mut().map(|p| std::mem::take(&mut p.buf)).collect() }
}
