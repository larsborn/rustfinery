//! Accurate integer inverse DCT as Pillow's libjpeg-turbo build executes it on x86-64:
//! `jsimd_idct_islow_avx2` (`simd/x86_64/jidctint-avx2.asm`; the SSE2 version computes the
//! same). It follows `jidctint.c` but works on 16-bit lanes: dequantization and the first
//! additions wrap at 16 bits, the products are summed in 32 bits (`vpmaddwd`), the results of
//! both passes are saturated to 16 bits (`vpackssdw`), and the final samples are saturated to
//! -128..127 before adding 128 (instead of the `& RANGE_MASK` table lookup of the C code).
//! For coefficients of valid JPEG files both variants agree; they differ only for extreme
//! (corrupt) coefficient values, where Pillow's output follows the SIMD code.

const F_0_298: i32 = 2446;
const F_0_390: i32 = 3196;
const F_0_541: i32 = 4433;
const F_0_765: i32 = 6270;
const F_0_899: i32 = 7373;
const F_1_175: i32 = 9633;
const F_1_501: i32 = 12299;
const F_1_847: i32 = 15137;
const F_1_961: i32 = 16069;
const F_2_053: i32 = 16819;
const F_2_562: i32 = 20995;
const F_3_072: i32 = 25172;

#[inline]
fn madd(a: i16, ca: i32, b: i16, cb: i32) -> i32 {
    // vpmaddwd: both products are exact in 32 bits, their sum wraps
    (a as i32 * (ca as i16) as i32).wrapping_add(b as i32 * (cb as i16) as i32)
}

#[inline]
fn sat16(v: i32) -> i16 {
    v.clamp(i16::MIN as i32, i16::MAX as i32) as i16
}

/// One 8-point pass (`DODCT`) on 16-bit inputs; returns the descaled, saturated outputs.
#[inline]
fn dodct(i: [i16; 8], shift: u32) -> [i16; 8] {
    // even part
    let tmp3 = madd(i[2], F_0_541 + F_0_765, i[6], F_0_541);
    let tmp2 = madd(i[2], F_0_541, i[6], F_0_541 - F_1_847);
    let t0 = (i[0].wrapping_add(i[4]) as i32) << 13;
    let t1 = (i[0].wrapping_sub(i[4]) as i32) << 13;
    let tmp10 = t0.wrapping_add(tmp3);
    let tmp13 = t0.wrapping_sub(tmp3);
    let tmp11 = t1.wrapping_add(tmp2);
    let tmp12 = t1.wrapping_sub(tmp2);
    // odd part
    let z3 = i[7].wrapping_add(i[3]);
    let z4 = i[5].wrapping_add(i[1]);
    let z3p = madd(z3, F_1_175 - F_1_961, z4, F_1_175);
    let z4p = madd(z3, F_1_175, z4, F_1_175 - F_0_390);
    let o0 = madd(i[7], F_0_298 - F_0_899, i[1], -F_0_899).wrapping_add(z3p);
    let o1 = madd(i[5], F_2_053 - F_2_562, i[3], -F_2_562).wrapping_add(z4p);
    let o3 = madd(i[7], -F_0_899, i[1], F_1_501 - F_0_899).wrapping_add(z4p);
    let o2 = madd(i[5], -F_2_562, i[3], F_3_072 - F_2_562).wrapping_add(z3p);
    let round = 1i32 << (shift - 1);
    let d = |v: i32| sat16(v.wrapping_add(round) >> shift);
    [
        d(tmp10.wrapping_add(o3)),
        d(tmp11.wrapping_add(o2)),
        d(tmp12.wrapping_add(o1)),
        d(tmp13.wrapping_add(o0)),
        d(tmp13.wrapping_sub(o0)),
        d(tmp12.wrapping_sub(o1)),
        d(tmp11.wrapping_sub(o2)),
        d(tmp10.wrapping_sub(o3)),
    ]
}

/// Dequantize and inverse-transform one block; writes 8 rows of 8 samples at
/// `out[r * stride..]`.
pub fn idct_islow(coef: &[i16; 64], qt: &[i16; 64], out: &mut [u8], stride: usize) {
    let mut ws = [[0i16; 8]; 8]; // ws[row][col] after pass 1
    let ac_zero = coef[8..].iter().all(|&c| c == 0);
    if ac_zero {
        for c in 0..8 {
            let v = coef[c].wrapping_mul(qt[c]).wrapping_shl(2);
            for r in 0..8 {
                ws[r][c] = v;
            }
        }
    } else {
        for c in 0..8 {
            let mut col = [0i16; 8];
            for k in 0..8 {
                col[k] = coef[k * 8 + c].wrapping_mul(qt[k * 8 + c]);
            }
            let o = dodct(col, 11);
            for k in 0..8 {
                ws[k][c] = o[k];
            }
        }
    }
    for r in 0..8 {
        let o = dodct(ws[r], 18);
        let dst = &mut out[r * stride..r * stride + 8];
        for k in 0..8 {
            dst[k] = ((o[k].clamp(-128, 127) as i32) + 128) as u8;
        }
    }
}
