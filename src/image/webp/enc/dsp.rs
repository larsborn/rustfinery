//! Encoder DSP functions of libwebp (`dsp/enc.c`, C versions), working on blocks with the stride
//! `BPS` inside byte buffers addressed by offsets.

pub(super) const BPS: usize = 32;

pub(super) const I16DC16: usize = 0;
pub(super) const I16TM16: usize = I16DC16 + 16;
pub(super) const I16VE16: usize = 16 * BPS;
pub(super) const I16HE16: usize = I16VE16 + 16;
pub(super) const C8DC8: usize = 2 * 16 * BPS;
pub(super) const C8TM8: usize = C8DC8 + 16;
pub(super) const C8VE8: usize = 2 * 16 * BPS + 8 * BPS;
pub(super) const C8HE8: usize = C8VE8 + 16;
pub(super) const I4DC4: usize = 3 * 16 * BPS;
pub(super) const I4TM4: usize = I4DC4 + 4;
pub(super) const I4VE4: usize = I4DC4 + 8;
pub(super) const I4HE4: usize = I4DC4 + 12;
pub(super) const I4RD4: usize = I4DC4 + 16;
pub(super) const I4VR4: usize = I4DC4 + 20;
pub(super) const I4LD4: usize = I4DC4 + 24;
pub(super) const I4VL4: usize = I4DC4 + 28;
pub(super) const I4HD4: usize = 3 * 16 * BPS + 4 * BPS;
pub(super) const I4HU4: usize = I4HD4 + 4;
pub(super) const I4TMP: usize = I4HD4 + 8;

pub(super) const MAX_COEFF_THRESH: usize = 31;
pub(super) const QFIX: u32 = 17;
pub(super) const MAX_LEVEL: i32 = 2047;

pub(super) const DSP_SCAN: [usize; 24] = [
    0, 4, 8, 12, 4 * BPS, 4 + 4 * BPS, 8 + 4 * BPS, 12 + 4 * BPS, 8 * BPS, 4 + 8 * BPS, 8 + 8 * BPS, 12 + 8 * BPS,
    12 * BPS, 4 + 12 * BPS, 8 + 12 * BPS, 12 + 12 * BPS, 0, 4, 4 * BPS, 4 + 4 * BPS, 8, 12, 8 + 4 * BPS, 12 + 4 * BPS,
];

pub(super) const ZIGZAG: [usize; 16] = [0, 1, 4, 8, 5, 2, 3, 6, 9, 12, 13, 10, 7, 11, 14, 15];

#[inline]
pub(super) fn clip_8b(v: i32) -> u8 {
    if v & !0xff == 0 {
        v as u8
    } else if v < 0 {
        0
    } else {
        255
    }
}

#[inline]
fn mul1(a: i32) -> i32 {
    ((a * 20091) >> 16) + a
}

#[inline]
fn mul2(a: i32) -> i32 {
    (a * 35468) >> 16
}

/// `VP8Matrix`.
#[derive(Clone, Copy, Default)]
pub(super) struct Matrix {
    pub q: [u16; 16],
    pub iq: [u16; 16],
    pub bias: [u32; 16],
    pub zthresh: [u32; 16],
    pub sharpen: [u16; 16],
}

#[inline]
pub(super) fn quantdiv(n: u32, iq: u32, b: u32) -> i32 {
    (n.wrapping_mul(iq).wrapping_add(b) >> QFIX) as i32
}

/// `VP8FTransform`.
pub(super) fn ftransform(src: &[u8], so: usize, r: &[u8], ro: usize, out: &mut [i16]) {
    let mut tmp = [0i32; 16];
    for i in 0..4 {
        let s = so + i * BPS;
        let p = ro + i * BPS;
        let d0 = src[s] as i32 - r[p] as i32;
        let d1 = src[s + 1] as i32 - r[p + 1] as i32;
        let d2 = src[s + 2] as i32 - r[p + 2] as i32;
        let d3 = src[s + 3] as i32 - r[p + 3] as i32;
        let a0 = d0 + d3;
        let a1 = d1 + d2;
        let a2 = d1 - d2;
        let a3 = d0 - d3;
        tmp[i * 4] = (a0 + a1) * 8;
        tmp[1 + i * 4] = (a2 * 2217 + a3 * 5352 + 1812) >> 9;
        tmp[2 + i * 4] = (a0 - a1) * 8;
        tmp[3 + i * 4] = (a3 * 2217 - a2 * 5352 + 937) >> 9;
    }
    for i in 0..4 {
        let a0 = tmp[i] + tmp[12 + i];
        let a1 = tmp[4 + i] + tmp[8 + i];
        let a2 = tmp[4 + i] - tmp[8 + i];
        let a3 = tmp[i] - tmp[12 + i];
        out[i] = ((a0 + a1 + 7) >> 4) as i16;
        out[4 + i] = (((a2 * 2217 + a3 * 5352 + 12000) >> 16) + (a3 != 0) as i32) as i16;
        out[8 + i] = ((a0 - a1 + 7) >> 4) as i16;
        out[12 + i] = ((a3 * 2217 - a2 * 5352 + 51000) >> 16) as i16;
    }
}

/// `VP8FTransform2`.
pub(super) fn ftransform2(src: &[u8], so: usize, r: &[u8], ro: usize, out: &mut [i16]) {
    ftransform(src, so, r, ro, &mut out[..16]);
    ftransform(src, so + 4, r, ro + 4, &mut out[16..32]);
}

/// `VP8FTransformWHT`: `input` holds 16 blocks of 16 coefficients.
pub(super) fn ftransform_wht(input: &[[i16; 16]; 16], out: &mut [i16; 16]) {
    let mut tmp = [0i32; 16];
    // in += 64 per row: rows of 4 blocks, the DC of blocks 4i..4i+3
    for i in 0..4 {
        let b = 4 * i;
        let a0 = input[b][0] as i32 + input[b + 2][0] as i32;
        let a1 = input[b + 1][0] as i32 + input[b + 3][0] as i32;
        let a2 = input[b + 1][0] as i32 - input[b + 3][0] as i32;
        let a3 = input[b][0] as i32 - input[b + 2][0] as i32;
        tmp[i * 4] = a0 + a1;
        tmp[1 + i * 4] = a3 + a2;
        tmp[2 + i * 4] = a3 - a2;
        tmp[3 + i * 4] = a0 - a1;
    }
    for i in 0..4 {
        let a0 = tmp[i] + tmp[8 + i];
        let a1 = tmp[4 + i] + tmp[12 + i];
        let a2 = tmp[4 + i] - tmp[12 + i];
        let a3 = tmp[i] - tmp[8 + i];
        let b0 = a0 + a1;
        let b1 = a3 + a2;
        let b2 = a3 - a2;
        let b3 = a0 - a1;
        out[i] = (b0 >> 1) as i16;
        out[4 + i] = (b1 >> 1) as i16;
        out[8 + i] = (b2 >> 1) as i16;
        out[12 + i] = (b3 >> 1) as i16;
    }
}

/// `VP8TransformWHT` (the decoder's inverse WHT): writes the DC of the 16 blocks.
pub(super) fn transform_wht(input: &[i16; 16], out: &mut [[i16; 16]; 16]) {
    let mut tmp = [0i32; 16];
    for i in 0..4 {
        let a0 = input[i] as i32 + input[12 + i] as i32;
        let a1 = input[4 + i] as i32 + input[8 + i] as i32;
        let a2 = input[4 + i] as i32 - input[8 + i] as i32;
        let a3 = input[i] as i32 - input[12 + i] as i32;
        tmp[i] = a0 + a1;
        tmp[8 + i] = a0 - a1;
        tmp[4 + i] = a3 + a2;
        tmp[12 + i] = a3 - a2;
    }
    for i in 0..4 {
        let dc = tmp[i * 4] + 3;
        let a0 = dc + tmp[3 + i * 4];
        let a1 = tmp[1 + i * 4] + tmp[2 + i * 4];
        let a2 = tmp[1 + i * 4] - tmp[2 + i * 4];
        let a3 = dc - tmp[3 + i * 4];
        // out[0], out[16], out[32], out[48] with out += 64: blocks 4i, 4i+1, 4i+2, 4i+3
        out[4 * i][0] = ((a0 + a1) >> 3) as i16;
        out[4 * i + 1][0] = ((a3 + a2) >> 3) as i16;
        out[4 * i + 2][0] = ((a0 - a1) >> 3) as i16;
        out[4 * i + 3][0] = ((a3 - a2) >> 3) as i16;
    }
}

fn itransform_one(r: &[u8], ro: usize, input: &[i16], dst: &mut [u8], d: usize) {
    let mut c = [0i32; 16];
    for i in 0..4 {
        let a = input[i] as i32 + input[8 + i] as i32;
        let b = input[i] as i32 - input[8 + i] as i32;
        let cc = mul2(input[4 + i] as i32) - mul1(input[12 + i] as i32);
        let dd = mul1(input[4 + i] as i32) + mul2(input[12 + i] as i32);
        c[4 * i] = a + dd;
        c[4 * i + 1] = b + cc;
        c[4 * i + 2] = b - cc;
        c[4 * i + 3] = a - dd;
    }
    for i in 0..4 {
        let dc = c[i] + 4;
        let a = dc + c[8 + i];
        let b = dc - c[8 + i];
        let cc = mul2(c[4 + i]) - mul1(c[12 + i]);
        let dd = mul1(c[4 + i]) + mul2(c[12 + i]);
        let row = i * BPS;
        dst[d + row] = clip_8b(r[ro + row] as i32 + ((a + dd) >> 3));
        dst[d + row + 1] = clip_8b(r[ro + row + 1] as i32 + ((b + cc) >> 3));
        dst[d + row + 2] = clip_8b(r[ro + row + 2] as i32 + ((b - cc) >> 3));
        dst[d + row + 3] = clip_8b(r[ro + row + 3] as i32 + ((a - dd) >> 3));
    }
}

/// `VP8ITransform`.
pub(super) fn itransform(r: &[u8], ro: usize, input: &[i16], dst: &mut [u8], d: usize, do_two: bool) {
    itransform_one(r, ro, &input[..16], dst, d);
    if do_two {
        itransform_one(r, ro + 4, &input[16..32], dst, d + 4);
    }
}

fn fill(dst: &mut [u8], d: usize, value: u8, size: usize) {
    for j in 0..size {
        dst[d + j * BPS..d + j * BPS + size].fill(value);
    }
}

fn vertical_pred(dst: &mut [u8], d: usize, top: Option<&[u8]>, size: usize) {
    match top {
        Some(t) => {
            for j in 0..size {
                dst[d + j * BPS..d + j * BPS + size].copy_from_slice(&t[..size]);
            }
        }
        None => fill(dst, d, 127, size),
    }
}

/// `left` is addressed with an offset of 1: `left[0]` is the top-left sample.
fn horizontal_pred(dst: &mut [u8], d: usize, left: Option<&[u8]>, size: usize) {
    match left {
        Some(l) => {
            for j in 0..size {
                dst[d + j * BPS..d + j * BPS + size].fill(l[1 + j]);
            }
        }
        None => fill(dst, d, 129, size),
    }
}

fn true_motion(dst: &mut [u8], d: usize, left: Option<&[u8]>, top: Option<&[u8]>, size: usize) {
    match (left, top) {
        (Some(l), Some(t)) => {
            let tl = l[0] as i32;
            for y in 0..size {
                let base = l[1 + y] as i32 - tl;
                for x in 0..size {
                    dst[d + y * BPS + x] = clip_8b(base + t[x] as i32);
                }
            }
        }
        (Some(_), None) => horizontal_pred(dst, d, left, size),
        (None, Some(_)) => vertical_pred(dst, d, top, size),
        (None, None) => fill(dst, d, 129, size),
    }
}

fn dc_mode(dst: &mut [u8], d: usize, left: Option<&[u8]>, top: Option<&[u8]>, size: usize, round: i32, shift: i32) {
    let mut dc: i32 = 0;
    let value = match (top, left) {
        (Some(t), _) => {
            for j in 0..size {
                dc += t[j] as i32;
            }
            if let Some(l) = left {
                for j in 0..size {
                    dc += l[1 + j] as i32;
                }
            } else {
                dc += dc;
            }
            (dc + round) >> shift
        }
        (None, Some(l)) => {
            for j in 0..size {
                dc += l[1 + j] as i32;
            }
            dc += dc;
            (dc + round) >> shift
        }
        (None, None) => 0x80,
    };
    fill(dst, d, value as u8, size);
}

/// `VP8EncPredChroma8`: `left` holds u_left (with its top-left at index 0) and v_left at index
/// 16; `top` holds 8 u then 8 v samples.
pub(super) fn pred_chroma8(dst: &mut [u8], left: Option<&[u8]>, top: Option<&[u8]>) {
    dc_mode(dst, C8DC8, left, top, 8, 8, 4);
    vertical_pred(dst, C8VE8, top, 8);
    horizontal_pred(dst, C8HE8, left, 8);
    true_motion(dst, C8TM8, left, top, 8);
    let top2 = top.map(|t| &t[8..]);
    let left2 = left.map(|l| &l[16..]);
    dc_mode(dst, C8DC8 + 8, left2, top2, 8, 8, 4);
    vertical_pred(dst, C8VE8 + 8, top2, 8);
    horizontal_pred(dst, C8HE8 + 8, left2, 8);
    true_motion(dst, C8TM8 + 8, left2, top2, 8);
}

/// `VP8EncPredLuma16`.
pub(super) fn pred_luma16(dst: &mut [u8], left: Option<&[u8]>, top: Option<&[u8]>) {
    dc_mode(dst, I16DC16, left, top, 16, 16, 5);
    vertical_pred(dst, I16VE16, top, 16);
    horizontal_pred(dst, I16HE16, left, 16);
    true_motion(dst, I16TM16, left, top, 16);
}

#[inline]
fn avg3(a: i32, b: i32, c: i32) -> u8 {
    ((a + 2 * b + c + 2) >> 2) as u8
}

#[inline]
fn avg2(a: i32, b: i32) -> u8 {
    ((a + b + 1) >> 1) as u8
}

/// `VP8EncPredLuma4`: `b` is the boundary buffer and `t` the index of the top sample.
pub(super) fn pred_luma4(dst: &mut [u8], b: &[u8], t: usize) {
    let top = |i: isize| b[(t as isize + i) as usize] as i32;
    macro_rules! dst {
        ($o:expr, $x:expr, $y:expr) => {
            dst[$o + $x + $y * BPS]
        };
    }
    // DC4
    {
        let mut dc: u32 = 4;
        for i in 0..4 {
            dc += (top(i) + top(-5 + i)) as u32;
        }
        fill(dst, I4DC4, (dc >> 3) as u8, 4);
    }
    // TM4
    {
        let tl = top(-1);
        for y in 0..4 {
            let base = top(-2 - y as isize) - tl;
            for x in 0..4 {
                dst!(I4TM4, x, y) = clip_8b(base + top(x as isize));
            }
        }
    }
    // VE4
    {
        let vals = [
            avg3(top(-1), top(0), top(1)),
            avg3(top(0), top(1), top(2)),
            avg3(top(1), top(2), top(3)),
            avg3(top(2), top(3), top(4)),
        ];
        for i in 0..4 {
            dst[I4VE4 + i * BPS..I4VE4 + i * BPS + 4].copy_from_slice(&vals);
        }
    }
    let x_ = top(-1);
    let i_ = top(-2);
    let j_ = top(-3);
    let k_ = top(-4);
    let l_ = top(-5);
    let a_ = top(0);
    let b_ = top(1);
    let c_ = top(2);
    let d_ = top(3);
    let e_ = top(4);
    let f_ = top(5);
    let g_ = top(6);
    let h_ = top(7);
    // HE4
    {
        let rows = [avg3(x_, i_, j_), avg3(i_, j_, k_), avg3(j_, k_, l_), avg3(k_, l_, l_)];
        for (y, v) in rows.iter().enumerate() {
            dst[I4HE4 + y * BPS..I4HE4 + y * BPS + 4].fill(*v);
        }
    }
    // RD4
    {
        let o = I4RD4;
        dst!(o, 0, 3) = avg3(j_, k_, l_);
        let v = avg3(i_, j_, k_);
        dst!(o, 0, 2) = v;
        dst!(o, 1, 3) = v;
        let v = avg3(x_, i_, j_);
        dst!(o, 0, 1) = v;
        dst!(o, 1, 2) = v;
        dst!(o, 2, 3) = v;
        let v = avg3(a_, x_, i_);
        dst!(o, 0, 0) = v;
        dst!(o, 1, 1) = v;
        dst!(o, 2, 2) = v;
        dst!(o, 3, 3) = v;
        let v = avg3(b_, a_, x_);
        dst!(o, 1, 0) = v;
        dst!(o, 2, 1) = v;
        dst!(o, 3, 2) = v;
        let v = avg3(c_, b_, a_);
        dst!(o, 2, 0) = v;
        dst!(o, 3, 1) = v;
        dst!(o, 3, 0) = avg3(d_, c_, b_);
    }
    // VR4
    {
        let o = I4VR4;
        let v = avg2(x_, a_);
        dst!(o, 0, 0) = v;
        dst!(o, 1, 2) = v;
        let v = avg2(a_, b_);
        dst!(o, 1, 0) = v;
        dst!(o, 2, 2) = v;
        let v = avg2(b_, c_);
        dst!(o, 2, 0) = v;
        dst!(o, 3, 2) = v;
        dst!(o, 3, 0) = avg2(c_, d_);
        dst!(o, 0, 3) = avg3(k_, j_, i_);
        dst!(o, 0, 2) = avg3(j_, i_, x_);
        let v = avg3(i_, x_, a_);
        dst!(o, 0, 1) = v;
        dst!(o, 1, 3) = v;
        let v = avg3(x_, a_, b_);
        dst!(o, 1, 1) = v;
        dst!(o, 2, 3) = v;
        let v = avg3(a_, b_, c_);
        dst!(o, 2, 1) = v;
        dst!(o, 3, 3) = v;
        dst!(o, 3, 1) = avg3(b_, c_, d_);
    }
    // LD4
    {
        let o = I4LD4;
        dst!(o, 0, 0) = avg3(a_, b_, c_);
        let v = avg3(b_, c_, d_);
        dst!(o, 1, 0) = v;
        dst!(o, 0, 1) = v;
        let v = avg3(c_, d_, e_);
        dst!(o, 2, 0) = v;
        dst!(o, 1, 1) = v;
        dst!(o, 0, 2) = v;
        let v = avg3(d_, e_, f_);
        dst!(o, 3, 0) = v;
        dst!(o, 2, 1) = v;
        dst!(o, 1, 2) = v;
        dst!(o, 0, 3) = v;
        let v = avg3(e_, f_, g_);
        dst!(o, 3, 1) = v;
        dst!(o, 2, 2) = v;
        dst!(o, 1, 3) = v;
        let v = avg3(f_, g_, h_);
        dst!(o, 3, 2) = v;
        dst!(o, 2, 3) = v;
        dst!(o, 3, 3) = avg3(g_, h_, h_);
    }
    // VL4
    {
        let o = I4VL4;
        dst!(o, 0, 0) = avg2(a_, b_);
        let v = avg2(b_, c_);
        dst!(o, 1, 0) = v;
        dst!(o, 0, 2) = v;
        let v = avg2(c_, d_);
        dst!(o, 2, 0) = v;
        dst!(o, 1, 2) = v;
        let v = avg2(d_, e_);
        dst!(o, 3, 0) = v;
        dst!(o, 2, 2) = v;
        dst!(o, 0, 1) = avg3(a_, b_, c_);
        let v = avg3(b_, c_, d_);
        dst!(o, 1, 1) = v;
        dst!(o, 0, 3) = v;
        let v = avg3(c_, d_, e_);
        dst!(o, 2, 1) = v;
        dst!(o, 1, 3) = v;
        let v = avg3(d_, e_, f_);
        dst!(o, 3, 1) = v;
        dst!(o, 2, 3) = v;
        dst!(o, 3, 2) = avg3(e_, f_, g_);
        dst!(o, 3, 3) = avg3(f_, g_, h_);
    }
    // HD4
    {
        let o = I4HD4;
        let v = avg2(i_, x_);
        dst!(o, 0, 0) = v;
        dst!(o, 2, 1) = v;
        let v = avg2(j_, i_);
        dst!(o, 0, 1) = v;
        dst!(o, 2, 2) = v;
        let v = avg2(k_, j_);
        dst!(o, 0, 2) = v;
        dst!(o, 2, 3) = v;
        dst!(o, 0, 3) = avg2(l_, k_);
        dst!(o, 3, 0) = avg3(a_, b_, c_);
        dst!(o, 2, 0) = avg3(x_, a_, b_);
        let v = avg3(i_, x_, a_);
        dst!(o, 1, 0) = v;
        dst!(o, 3, 1) = v;
        let v = avg3(j_, i_, x_);
        dst!(o, 1, 1) = v;
        dst!(o, 3, 2) = v;
        let v = avg3(k_, j_, i_);
        dst!(o, 1, 2) = v;
        dst!(o, 3, 3) = v;
        dst!(o, 1, 3) = avg3(l_, k_, j_);
    }
    // HU4
    {
        let o = I4HU4;
        dst!(o, 0, 0) = avg2(i_, j_);
        let v = avg2(j_, k_);
        dst!(o, 2, 0) = v;
        dst!(o, 0, 1) = v;
        let v = avg2(k_, l_);
        dst!(o, 2, 1) = v;
        dst!(o, 0, 2) = v;
        dst!(o, 1, 0) = avg3(i_, j_, k_);
        let v = avg3(j_, k_, l_);
        dst!(o, 3, 0) = v;
        dst!(o, 1, 1) = v;
        let v = avg3(k_, l_, l_);
        dst!(o, 3, 1) = v;
        dst!(o, 1, 2) = v;
        let l = l_ as u8;
        dst!(o, 3, 2) = l;
        dst!(o, 2, 2) = l;
        dst!(o, 0, 3) = l;
        dst!(o, 1, 3) = l;
        dst!(o, 2, 3) = l;
        dst!(o, 3, 3) = l;
    }
}

fn get_sse(a: &[u8], ao: usize, b: &[u8], bo: usize, w: usize, h: usize) -> i32 {
    let mut count = 0i32;
    for y in 0..h {
        for x in 0..w {
            let diff = a[ao + y * BPS + x] as i32 - b[bo + y * BPS + x] as i32;
            count += diff * diff;
        }
    }
    count
}

pub(super) fn sse16x16(a: &[u8], ao: usize, b: &[u8], bo: usize) -> i32 {
    get_sse(a, ao, b, bo, 16, 16)
}
pub(super) fn sse16x8(a: &[u8], ao: usize, b: &[u8], bo: usize) -> i32 {
    get_sse(a, ao, b, bo, 16, 8)
}
pub(super) fn sse4x4(a: &[u8], ao: usize, b: &[u8], bo: usize) -> i32 {
    get_sse(a, ao, b, bo, 4, 4)
}

/// `VP8Mean16x4`.
pub(super) fn mean16x4(r: &[u8], o: usize, dc: &mut [u32]) {
    for k in 0..4 {
        let mut avg = 0u32;
        for y in 0..4 {
            for x in 0..4 {
                avg += r[o + 4 * k + x + y * BPS] as u32;
            }
        }
        dc[k] = avg;
    }
}

fn ttransform(input: &[u8], o: usize, w: &[u16; 16]) -> i32 {
    let mut sum = 0i32;
    let mut tmp = [0i32; 16];
    for i in 0..4 {
        let p = o + i * BPS;
        let a0 = input[p] as i32 + input[p + 2] as i32;
        let a1 = input[p + 1] as i32 + input[p + 3] as i32;
        let a2 = input[p + 1] as i32 - input[p + 3] as i32;
        let a3 = input[p] as i32 - input[p + 2] as i32;
        tmp[i * 4] = a0 + a1;
        tmp[1 + i * 4] = a3 + a2;
        tmp[2 + i * 4] = a3 - a2;
        tmp[3 + i * 4] = a0 - a1;
    }
    for i in 0..4 {
        let a0 = tmp[i] + tmp[8 + i];
        let a1 = tmp[4 + i] + tmp[12 + i];
        let a2 = tmp[4 + i] - tmp[12 + i];
        let a3 = tmp[i] - tmp[8 + i];
        let b0 = a0 + a1;
        let b1 = a3 + a2;
        let b2 = a3 - a2;
        let b3 = a0 - a1;
        sum += w[i] as i32 * b0.abs();
        sum += w[4 + i] as i32 * b1.abs();
        sum += w[8 + i] as i32 * b2.abs();
        sum += w[12 + i] as i32 * b3.abs();
    }
    sum
}

/// `VP8TDisto4x4`.
pub(super) fn tdisto4x4(a: &[u8], ao: usize, b: &[u8], bo: usize, w: &[u16; 16]) -> i32 {
    let sum1 = ttransform(a, ao, w);
    let sum2 = ttransform(b, bo, w);
    (sum2 - sum1).abs() >> 5
}

/// `VP8TDisto16x16`.
pub(super) fn tdisto16x16(a: &[u8], ao: usize, b: &[u8], bo: usize, w: &[u16; 16]) -> i32 {
    let mut d = 0;
    for y in (0..16 * BPS).step_by(4 * BPS) {
        for x in (0..16).step_by(4) {
            d += tdisto4x4(a, ao + x + y, b, bo + x + y, w);
        }
    }
    d
}

/// `VP8EncQuantizeBlock` (also used for the WHT block).
pub(super) fn quantize_block(input: &mut [i16], out: &mut [i16], mtx: &Matrix) -> i32 {
    let mut last: i32 = -1;
    for n in 0..16 {
        let j = ZIGZAG[n];
        let sign = input[j] < 0;
        let coeff = (if sign { -(input[j] as i32) } else { input[j] as i32 }) as u32 + mtx.sharpen[j] as u32;
        if coeff > mtx.zthresh[j] {
            let q = mtx.q[j] as u32;
            let iq = mtx.iq[j] as u32;
            let b = mtx.bias[j];
            let mut level = quantdiv(coeff, iq, b);
            if level > MAX_LEVEL {
                level = MAX_LEVEL;
            }
            if sign {
                level = -level;
            }
            input[j] = (level * q as i32) as i16;
            out[n] = level as i16;
            if level != 0 {
                last = n as i32;
            }
        } else {
            out[n] = 0;
            input[j] = 0;
        }
    }
    (last >= 0) as i32
}

/// `VP8EncQuantize2Blocks`.
pub(super) fn quantize2blocks(input: &mut [i16], out: &mut [i16], mtx: &Matrix) -> i32 {
    let (i0, i1) = input.split_at_mut(16);
    let (o0, o1) = out.split_at_mut(16);
    let mut nz = quantize_block(i0, o0, mtx);
    nz |= quantize_block(&mut i1[..16], &mut o1[..16], mtx) << 1;
    nz
}

/// `VP8Histogram` and `VP8CollectHistogram`.
pub(super) struct Histogram {
    pub max_value: i32,
    pub last_non_zero: i32,
}

pub(super) fn collect_histogram(r: &[u8], ro: usize, pred: &[u8], po: usize, start: usize, end: usize) -> Histogram {
    let mut distribution = [0i32; MAX_COEFF_THRESH + 1];
    for j in start..end {
        let mut out = [0i16; 16];
        ftransform(r, ro + DSP_SCAN[j], pred, po + DSP_SCAN[j], &mut out);
        for k in 0..16 {
            let v = (out[k] as i32).abs() >> 3;
            let clipped = if v > MAX_COEFF_THRESH as i32 { MAX_COEFF_THRESH as i32 } else { v };
            distribution[clipped as usize] += 1;
        }
    }
    let mut max_value = 0;
    let mut last_non_zero = 1;
    for (k, &value) in distribution.iter().enumerate() {
        if value > 0 {
            if value > max_value {
                max_value = value;
            }
            last_non_zero = k as i32;
        }
    }
    Histogram { max_value, last_non_zero }
}

/// `IsFlat` (C version).
pub(super) fn is_flat(levels: &[i16], num_blocks: usize, thresh: i32) -> bool {
    let mut score = 0;
    for b in 0..num_blocks {
        for i in 1..16 {
            score += (levels[b * 16 + i] != 0) as i32;
            if score > thresh {
                return false;
            }
        }
    }
    true
}

/// `IsFlatSource16`.
pub(super) fn is_flat_source16(src: &[u8], o: usize) -> bool {
    let v = src[o];
    for i in 0..16 {
        if src[o + i * BPS..o + i * BPS + 16].iter().any(|&p| p != v) {
            return false;
        }
    }
    true
}

/// Copies a `w` x `h` block between buffers with stride `BPS`.
pub(super) fn copy_block(src: &[u8], so: usize, dst: &mut [u8], d: usize, w: usize, h: usize) {
    for y in 0..h {
        dst[d + y * BPS..d + y * BPS + w].copy_from_slice(&src[so + y * BPS..so + y * BPS + w]);
    }
}
