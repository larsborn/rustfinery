//! `image.save(out, "JPEG")` with default parameters: Pillow's `JpegEncode.c` driving
//! libjpeg-turbo 3.2.0's compressor (`jcparam.c`, `jcmarker.c`, `jccolor.c`, `jcprepct.c`,
//! `jcsample.c`, `jccoefct.c`, `jcdctmgr.c`, `jfdctint.c`, `jchuff.c`).

use super::dec::{
    NATURAL_ORDER, STD_BITS_AC_CHR, STD_BITS_AC_LUM, STD_BITS_DC_CHR, STD_BITS_DC_LUM, STD_VAL_AC_CHR,
    STD_VAL_AC_LUM, STD_VAL_DC,
};
use crate::error::{Error, Result};
use crate::image::{Image, InfoValue, Mode};

const STD_LUM_QT: [u32; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29,
    51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92, 49, 64, 78, 87, 103, 121,
    120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
];
const STD_CHR_QT: [u32; 64] = [
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99, 47, 66, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
];

fn quality_scaling(quality: i32) -> i32 {
    let q = quality.clamp(1, 100);
    if q < 50 {
        5000 / q
    } else {
        200 - q * 2
    }
}

fn scaled_table(basic: &[u32; 64], scale: i32) -> [u16; 64] {
    let mut t = [0u16; 64];
    for i in 0..64 {
        let mut v = (basic[i] as i64 * scale as i64 + 50) / 100;
        v = v.clamp(1, 32767).min(255); // force_baseline
        t[i] = v as u16;
    }
    t
}

/// Encoder-side derived Huffman table (`jpeg_make_c_derived_tbl`).
struct CTbl {
    code: [u32; 256],
    size: [u8; 256],
}

fn make_c_tbl(bits: &[u8; 17], vals: &[u8]) -> CTbl {
    let mut huffsize = [0u8; 257];
    let mut huffcode = [0u32; 257];
    let mut p = 0;
    for l in 1..=16 {
        for _ in 0..bits[l] {
            huffsize[p] = l as u8;
            p += 1;
        }
    }
    let last = p;
    let mut code = 0u32;
    let mut si = huffsize[0];
    p = 0;
    while huffsize[p] != 0 {
        while huffsize[p] == si {
            huffcode[p] = code;
            p += 1;
            code += 1;
        }
        code <<= 1;
        si += 1;
    }
    let mut t = CTbl { code: [0; 256], size: [0; 256] };
    for p in 0..last {
        let v = vals[p] as usize;
        t.code[v] = huffcode[p];
        t.size[v] = huffsize[p];
    }
    t
}

struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    nbits: u32,
}

impl BitWriter {
    fn put(&mut self, code: u32, size: u32) {
        if size == 0 {
            return;
        }
        self.acc = (self.acc << size) | (code as u64 & ((1u64 << size) - 1));
        self.nbits += size;
        while self.nbits >= 8 {
            self.nbits -= 8;
            let b = (self.acc >> self.nbits) as u8;
            self.out.push(b);
            if b == 0xff {
                self.out.push(0);
            }
        }
    }

    fn flush(&mut self) {
        if self.nbits > 0 {
            let pad = 8 - self.nbits;
            self.put((1 << pad) - 1, pad);
        }
    }
}

fn nbits(v: i32) -> u32 {
    32 - (v.unsigned_abs()).leading_zeros()
}

fn encode_block(bw: &mut BitWriter, block: &[i16; 64], last_dc: i32, dc: &CTbl, ac: &CTbl) {
    let temp = block[0] as i32 - last_dc;
    let nb = nbits(temp);
    bw.put(dc.code[nb as usize], dc.size[nb as usize] as u32);
    if nb > 0 {
        let v = if temp < 0 { temp - 1 } else { temp };
        bw.put(v as u32 & ((1u32 << nb) - 1), nb);
    }
    let mut r = 0u32;
    for k in 1..64 {
        let temp = block[NATURAL_ORDER[k]] as i32;
        if temp == 0 {
            r += 1;
            continue;
        }
        while r > 15 {
            bw.put(ac.code[0xf0], ac.size[0xf0] as u32);
            r -= 16;
        }
        let nb = nbits(temp);
        let sym = ((r << 4) + nb) as usize;
        bw.put(ac.code[sym], ac.size[sym] as u32);
        let v = if temp < 0 { temp - 1 } else { temp };
        bw.put(v as u32 & ((1u32 << nb) - 1), nb);
        r = 0;
    }
    if r > 0 {
        bw.put(ac.code[0], ac.size[0] as u32);
    }
}

// Forward DCT (jfdctint.c; the AVX2 version computes the same for 8-bit samples).
const CONST_BITS: i32 = 13;
const PASS1_BITS: i32 = 2;
const FIX_0_298631336: i32 = 2446;
const FIX_0_390180644: i32 = 3196;
const FIX_0_541196100: i32 = 4433;
const FIX_0_765366865: i32 = 6270;
const FIX_0_899976223: i32 = 7373;
const FIX_1_175875602: i32 = 9633;
const FIX_1_501321110: i32 = 12299;
const FIX_1_847759065: i32 = 15137;
const FIX_1_961570560: i32 = 16069;
const FIX_2_053119869: i32 = 16819;
const FIX_2_562915447: i32 = 20995;
const FIX_3_072711026: i32 = 25172;

fn descale(x: i32, n: i32) -> i32 {
    (x + (1 << (n - 1))) >> n
}

fn fdct_islow(data: &mut [i32; 64]) {
    for row in 0..8 {
        let d = &mut data[row * 8..row * 8 + 8];
        let tmp0 = d[0] + d[7];
        let tmp7 = d[0] - d[7];
        let tmp1 = d[1] + d[6];
        let tmp6 = d[1] - d[6];
        let tmp2 = d[2] + d[5];
        let tmp5 = d[2] - d[5];
        let tmp3 = d[3] + d[4];
        let tmp4 = d[3] - d[4];
        let tmp10 = tmp0 + tmp3;
        let tmp13 = tmp0 - tmp3;
        let tmp11 = tmp1 + tmp2;
        let tmp12 = tmp1 - tmp2;
        d[0] = ((tmp10 + tmp11) << PASS1_BITS) as i16 as i32;
        d[4] = ((tmp10 - tmp11) << PASS1_BITS) as i16 as i32;
        let z1 = (tmp12 + tmp13) * FIX_0_541196100;
        d[2] = descale(z1 + tmp13 * FIX_0_765366865, CONST_BITS - PASS1_BITS) as i16 as i32;
        d[6] = descale(z1 + tmp12 * -FIX_1_847759065, CONST_BITS - PASS1_BITS) as i16 as i32;
        let z1 = tmp4 + tmp7;
        let z2 = tmp5 + tmp6;
        let z3 = tmp4 + tmp6;
        let z4 = tmp5 + tmp7;
        let z5 = (z3 + z4) * FIX_1_175875602;
        let tmp4 = tmp4 * FIX_0_298631336;
        let tmp5 = tmp5 * FIX_2_053119869;
        let tmp6 = tmp6 * FIX_3_072711026;
        let tmp7 = tmp7 * FIX_1_501321110;
        let z1 = z1 * -FIX_0_899976223;
        let z2 = z2 * -FIX_2_562915447;
        let z3 = z3 * -FIX_1_961570560 + z5;
        let z4 = z4 * -FIX_0_390180644 + z5;
        d[7] = descale(tmp4 + z1 + z3, CONST_BITS - PASS1_BITS) as i16 as i32;
        d[5] = descale(tmp5 + z2 + z4, CONST_BITS - PASS1_BITS) as i16 as i32;
        d[3] = descale(tmp6 + z2 + z3, CONST_BITS - PASS1_BITS) as i16 as i32;
        d[1] = descale(tmp7 + z1 + z4, CONST_BITS - PASS1_BITS) as i16 as i32;
    }
    for col in 0..8 {
        let g = |k: usize| data[k * 8 + col];
        let tmp0 = g(0) + g(7);
        let tmp7 = g(0) - g(7);
        let tmp1 = g(1) + g(6);
        let tmp6 = g(1) - g(6);
        let tmp2 = g(2) + g(5);
        let tmp5 = g(2) - g(5);
        let tmp3 = g(3) + g(4);
        let tmp4 = g(3) - g(4);
        let tmp10 = tmp0 + tmp3;
        let tmp13 = tmp0 - tmp3;
        let tmp11 = tmp1 + tmp2;
        let tmp12 = tmp1 - tmp2;
        let mut o = [0i32; 8];
        o[0] = descale(tmp10 + tmp11, PASS1_BITS);
        o[4] = descale(tmp10 - tmp11, PASS1_BITS);
        let z1 = (tmp12 + tmp13) * FIX_0_541196100;
        o[2] = descale(z1 + tmp13 * FIX_0_765366865, CONST_BITS + PASS1_BITS);
        o[6] = descale(z1 + tmp12 * -FIX_1_847759065, CONST_BITS + PASS1_BITS);
        let z1 = tmp4 + tmp7;
        let z2 = tmp5 + tmp6;
        let z3 = tmp4 + tmp6;
        let z4 = tmp5 + tmp7;
        let z5 = (z3 + z4) * FIX_1_175875602;
        let tmp4 = tmp4 * FIX_0_298631336;
        let tmp5 = tmp5 * FIX_2_053119869;
        let tmp6 = tmp6 * FIX_3_072711026;
        let tmp7 = tmp7 * FIX_1_501321110;
        let z1 = z1 * -FIX_0_899976223;
        let z2 = z2 * -FIX_2_562915447;
        let z3 = z3 * -FIX_1_961570560 + z5;
        let z4 = z4 * -FIX_0_390180644 + z5;
        o[7] = descale(tmp4 + z1 + z3, CONST_BITS + PASS1_BITS);
        o[5] = descale(tmp5 + z2 + z4, CONST_BITS + PASS1_BITS);
        o[3] = descale(tmp6 + z2 + z3, CONST_BITS + PASS1_BITS);
        o[1] = descale(tmp7 + z1 + z4, CONST_BITS + PASS1_BITS);
        for k in 0..8 {
            data[k * 8 + col] = o[k] as i16 as i32;
        }
    }
}

/// `compute_reciprocal` for the 16-bit `DCTELEM` of SIMD builds: (reciprocal, correction,
/// total shift).
fn reciprocal(divisor: u32) -> (u32, u32, u32) {
    let b = 31 - divisor.leading_zeros(); // flss(divisor) - 1
    let mut r = 16 + b;
    let mut fq = (1u32 << r) / divisor;
    let fr = (1u32 << r) % divisor;
    let mut c = divisor / 2;
    if fr == 0 {
        fq >>= 1;
        r -= 1;
    } else if fr <= divisor / 2 {
        c += 1;
    } else {
        fq += 1;
    }
    (fq & 0xffff, c & 0xffff, r)
}

fn quantize(ws: &[i32; 64], div: &[(u32, u32, u32); 64], out: &mut [i16; 64]) {
    for i in 0..64 {
        let (recip, corr, shift) = div[i];
        let t = ws[i];
        let neg = t < 0;
        let a = (t.unsigned_abs() + corr) & 0xffff_ffff;
        let q = ((a as u64 * recip as u64) >> shift) as i32;
        out[i] = if neg { -q } else { q } as i16;
    }
}

struct Comp {
    id: u8,
    h: usize,
    v: usize,
    tq: usize,
    td: usize,
    wib: usize,
    hib: usize,
    /// Downsampled plane, `wib * 8` wide, padded to whole iMCU rows.
    plane: Vec<u8>,
}

fn div_round_up(a: usize, b: usize) -> usize {
    (a + b - 1) / b
}

/// The bytes of `image.save(out, "JPEG")`.
pub fn encode(image: &Image) -> Result<Vec<u8>> {
    encode_with(image, 75, None)
}

/// The bytes of `image.save(out, "MPO")`: for a single frame, `MpoImagePlugin._save` calls
/// `JpegImagePlugin._save`, so the output is the same as [`encode`].
pub fn encode_mpo(image: &Image) -> Result<Vec<u8>> {
    encode(image)
}

/// The encoder with a quality (`quality=`) and an explicit `subsampling=` (0 = 4:4:4,
/// 1 = 4:2:2, 2 = 4:2:0; `None` = the library default).
pub fn encode_with(image: &Image, quality: i32, subsampling: Option<u8>) -> Result<Vec<u8>> {
    let (w, h) = (image.width, image.height);
    let mode = image.mode;
    if !matches!(mode, Mode::One | Mode::L | Mode::RGB | Mode::RGBX | Mode::CMYK | Mode::YCbCr) {
        return Err(Error::Io(format!("cannot write mode {} as JPEG", mode.name())));
    }
    let comment: Option<Vec<u8>> = match image.info_get("comment") {
        Some(InfoValue::Bytes(b)) => Some(b.clone()),
        Some(InfoValue::Text(t)) => Some(t.as_bytes().to_vec()),
        _ => None,
    };
    if let Some(c) = &comment {
        if c.len() > 65533 {
            return Err(Error::Value("Comment is too long".into()));
        }
    }
    if w == 0 || h == 0 {
        return Err(Error::Value("tile cannot extend outside image".into()));
    }
    if w > 65500 || h > 65500 {
        // JERR_IMAGE_TOO_BIG
        return Err(Error::Io("encoder error -2 when writing image file".into()));
    }
    let gray = matches!(mode, Mode::One | Mode::L);
    let cmyk = mode == Mode::CMYK;
    let nc = if gray { 1 } else if cmyk { 4 } else { 3 };
    // jpeg_set_colorspace and Pillow's subsampling switch
    let mut samp: Vec<(usize, usize)> = match nc {
        1 => vec![(1, 1)],
        3 => vec![(2, 2), (1, 1), (1, 1)],
        _ => vec![(1, 1); 4],
    };
    if nc == 3 {
        match subsampling {
            Some(0) => samp = vec![(1, 1); 3],
            Some(1) => samp = vec![(2, 1), (1, 1), (1, 1)],
            Some(2) => samp = vec![(2, 2), (1, 1), (1, 1)],
            _ => {}
        }
    } else {
        // Pillow writes the 3-component factors into comp_info[0..2] for every mode
        match subsampling {
            Some(1) => {
                samp[0] = (2, 1);
            }
            Some(2) => {
                samp[0] = (2, 2);
            }
            _ => {}
        }
    }
    let ids: Vec<u8> = match nc {
        1 => vec![1],
        3 => vec![1, 2, 3],
        _ => vec![b'C', b'M', b'Y', b'K'],
    };
    let scale = quality_scaling(quality);
    let qt = [scaled_table(&STD_LUM_QT, scale), scaled_table(&STD_CHR_QT, scale)];
    let max_h = samp.iter().map(|s| s.0).max().unwrap();
    let max_v = samp.iter().map(|s| s.1).max().unwrap();
    // color conversion of the input rows, padded at the bottom to a multiple of max_v rows
    let rows = div_round_up(h, max_v) * max_v;
    let mut color: Vec<Vec<u8>> = vec![vec![0u8; w * rows]; nc];
    let ps = mode.pixel_size();
    let tab = rgb_ycc_table();
    for y in 0..h {
        let row = image.row(y);
        for x in 0..w {
            let p = &row[x * ps..x * ps + ps];
            let i = y * w + x;
            match mode {
                Mode::One | Mode::L => color[0][i] = p[0],
                Mode::CMYK => {
                    for k in 0..4 {
                        color[k][i] = 255 - p[k];
                    }
                }
                Mode::YCbCr => {
                    for k in 0..3 {
                        color[k][i] = p[k];
                    }
                }
                _ => {
                    let (r, g, b) = (p[0] as usize, p[1] as usize, p[2] as usize);
                    color[0][i] = ((tab[r] + tab[g + 256] + tab[b + 512]) >> 16) as u8;
                    color[1][i] = ((tab[r + 768] + tab[g + 1024] + tab[b + 1280]) >> 16) as u8;
                    color[2][i] = ((tab[r + 1280] + tab[g + 1536] + tab[b + 1792]) >> 16) as u8;
                }
            }
        }
    }
    for plane in color.iter_mut() {
        for y in h..rows {
            let (a, b) = plane.split_at_mut(y * w);
            b[..w].copy_from_slice(&a[(h - 1) * w..h * w]);
        }
    }
    let total_imcu_rows = div_round_up(h, max_v * 8);
    let mut comps: Vec<Comp> = Vec::with_capacity(nc);
    for ci in 0..nc {
        let (hs, vs) = samp[ci];
        let wib = div_round_up(w * hs, max_h * 8);
        let hib = div_round_up(h * vs, max_v * 8);
        let pw = wib * 8;
        let ph = total_imcu_rows * vs * 8;
        let mut plane = vec![0u8; pw * ph];
        // downsample each row group of max_v input rows into vs output rows
        let groups = rows / max_v;
        let src = &color[ci];
        let in_cols = pw * (max_h / hs);
        let mut inrow = vec![0u8; in_cols.max(w)];
        let mut produced = 0usize;
        for g in 0..groups {
            for orow in 0..vs {
                let out = &mut plane[(g * vs + orow) * pw..(g * vs + orow) * pw + pw];
                if hs == max_h && vs == max_v {
                    inrow[..w].copy_from_slice(&src[(g * max_v + orow) * w..(g * max_v + orow) * w + w]);
                    let last = inrow[w - 1];
                    for v in inrow[w..pw].iter_mut() {
                        *v = last;
                    }
                    out.copy_from_slice(&inrow[..pw]);
                } else if hs * 2 == max_h && vs == max_v {
                    inrow[..w].copy_from_slice(&src[(g * max_v + orow) * w..(g * max_v + orow) * w + w]);
                    let last = inrow[w - 1];
                    for v in inrow[w..pw * 2].iter_mut() {
                        *v = last;
                    }
                    let mut bias = 0u32;
                    for x in 0..pw {
                        out[x] = ((inrow[2 * x] as u32 + inrow[2 * x + 1] as u32 + bias) >> 1) as u8;
                        bias ^= 1;
                    }
                } else if hs * 2 == max_h && vs * 2 == max_v {
                    let r0 = g * max_v + orow * 2;
                    let mut in0 = vec![0u8; pw * 2];
                    let mut in1 = vec![0u8; pw * 2];
                    in0[..w].copy_from_slice(&src[r0 * w..r0 * w + w]);
                    in1[..w].copy_from_slice(&src[(r0 + 1) * w..(r0 + 1) * w + w]);
                    let (l0, l1) = (in0[w - 1], in1[w - 1]);
                    for x in w..pw * 2 {
                        in0[x] = l0;
                        in1[x] = l1;
                    }
                    let mut bias = 1u32;
                    for x in 0..pw {
                        out[x] = ((in0[2 * x] as u32 + in0[2 * x + 1] as u32 + in1[2 * x] as u32 + in1[2 * x + 1] as u32 + bias)
                            >> 2) as u8;
                        bias ^= 3;
                    }
                } else {
                    return Err(Error::NotImplemented("JPEG encoder sampling".into()));
                }
            }
            produced = (g + 1) * vs;
        }
        // pad to a whole iMCU row by repeating the last row
        for y in produced..ph {
            let (a, b) = plane.split_at_mut(y * pw);
            b[..pw].copy_from_slice(&a[(produced - 1) * pw..produced * pw]);
        }
        let tq = if ci == 0 || nc == 4 { 0 } else { 1 };
        comps.push(Comp { id: ids[ci], h: hs, v: vs, tq, td: tq, wib, hib, plane });
    }

    // headers
    let mut out = Vec::new();
    out.extend_from_slice(&[0xff, 0xd8]);
    if !cmyk {
        out.extend_from_slice(&[0xff, 0xe0, 0, 16, b'J', b'F', b'I', b'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0]);
    } else {
        out.extend_from_slice(&[0xff, 0xee, 0, 14, b'A', b'd', b'o', b'b', b'e', 0, 100, 0, 0, 0, 0, 0]);
    }
    if let Some(c) = &comment {
        if !c.is_empty() {
            out.extend_from_slice(&[0xff, 0xfe]);
            out.extend_from_slice(&((c.len() + 2) as u16).to_be_bytes());
            out.extend_from_slice(c);
        }
    }
    let mut sent_q = [false; 2];
    for c in &comps {
        if !sent_q[c.tq] {
            sent_q[c.tq] = true;
            out.extend_from_slice(&[0xff, 0xdb, 0, 67, c.tq as u8]);
            for i in 0..64 {
                out.push(qt[c.tq][NATURAL_ORDER[i]] as u8);
            }
        }
    }
    out.extend_from_slice(&[0xff, 0xc0]);
    out.extend_from_slice(&((8 + 3 * nc) as u16).to_be_bytes());
    out.push(8);
    out.extend_from_slice(&(h as u16).to_be_bytes());
    out.extend_from_slice(&(w as u16).to_be_bytes());
    out.push(nc as u8);
    for c in &comps {
        out.extend_from_slice(&[c.id, ((c.h << 4) + c.v) as u8, c.tq as u8]);
    }
    let mut sent_dc = [false; 2];
    let mut sent_ac = [false; 2];
    for c in &comps {
        if !sent_dc[c.td] {
            sent_dc[c.td] = true;
            let (bits, vals): (&[u8; 17], &[u8]) =
                if c.td == 0 { (&STD_BITS_DC_LUM, &STD_VAL_DC) } else { (&STD_BITS_DC_CHR, &STD_VAL_DC) };
            emit_dht(&mut out, c.td as u8, bits, vals);
        }
        if !sent_ac[c.td] {
            sent_ac[c.td] = true;
            let (bits, vals): (&[u8; 17], &[u8]) =
                if c.td == 0 { (&STD_BITS_AC_LUM, &STD_VAL_AC_LUM) } else { (&STD_BITS_AC_CHR, &STD_VAL_AC_CHR) };
            emit_dht(&mut out, 0x10 + c.td as u8, bits, vals);
        }
    }
    out.extend_from_slice(&[0xff, 0xda]);
    out.extend_from_slice(&((6 + 2 * nc) as u16).to_be_bytes());
    out.push(nc as u8);
    for c in &comps {
        out.extend_from_slice(&[c.id, ((c.td << 4) + c.td) as u8]);
    }
    out.extend_from_slice(&[0, 63, 0]);

    // entropy-coded data
    let dctbl = [make_c_tbl(&STD_BITS_DC_LUM, &STD_VAL_DC), make_c_tbl(&STD_BITS_DC_CHR, &STD_VAL_DC)];
    let actbl = [make_c_tbl(&STD_BITS_AC_LUM, &STD_VAL_AC_LUM), make_c_tbl(&STD_BITS_AC_CHR, &STD_VAL_AC_CHR)];
    let divisors: Vec<[(u32, u32, u32); 64]> = qt
        .iter()
        .map(|t| {
            let mut d = [(0, 0, 0); 64];
            for i in 0..64 {
                d[i] = reciprocal((t[i] as u32) << 3);
            }
            d
        })
        .collect();
    let mut bw = BitWriter { out, acc: 0, nbits: 0 };
    let mut last_dc = vec![0i32; nc];
    let fdct_block = |c: &Comp, by: usize, bx: usize, div: &[(u32, u32, u32); 64]| -> [i16; 64] {
        let pw = c.wib * 8;
        let mut ws = [0i32; 64];
        for r in 0..8 {
            for k in 0..8 {
                ws[r * 8 + k] = c.plane[(by * 8 + r) * pw + bx * 8 + k] as i32 - 128;
            }
        }
        fdct_islow(&mut ws);
        let mut q = [0i16; 64];
        quantize(&ws, div, &mut q);
        q
    };
    if nc == 1 {
        let c = &comps[0];
        // non-interleaved scan: MCU_rows_per_iMCU_row = v_samp (last row: last_row_height)
        for by in 0..c.hib {
            for bx in 0..c.wib {
                let blk = fdct_block(c, by, bx, &divisors[c.tq]);
                encode_block(&mut bw, &blk, last_dc[0], &dctbl[c.td], &actbl[c.td]);
                last_dc[0] = blk[0] as i32;
            }
        }
    } else {
        let mcus_per_row = div_round_up(w, max_h * 8);
        for imcu in 0..total_imcu_rows {
            for mcu_col in 0..mcus_per_row {
                for (ci, c) in comps.iter().enumerate() {
                    let last_col_width = {
                        let t = c.wib % c.h;
                        if t == 0 {
                            c.h
                        } else {
                            t
                        }
                    };
                    let last_row_height = {
                        let t = c.hib % c.v;
                        if t == 0 {
                            c.v
                        } else {
                            t
                        }
                    };
                    let blockcnt = if mcu_col < mcus_per_row - 1 { c.h } else { last_col_width };
                    let mut prev_dc: i16 = 0;
                    let mut row_blocks: Vec<[i16; 64]> = Vec::new();
                    for yindex in 0..c.v {
                        let mut blocks: Vec<[i16; 64]> = Vec::with_capacity(c.h);
                        if imcu < total_imcu_rows - 1 || yindex < last_row_height {
                            for xi in 0..blockcnt {
                                blocks.push(fdct_block(c, imcu * c.v + yindex, mcu_col * c.h + xi, &divisors[c.tq]));
                            }
                            for _ in blockcnt..c.h {
                                let mut b = [0i16; 64];
                                b[0] = blocks.last().unwrap()[0];
                                blocks.push(b);
                            }
                        } else {
                            // dummy blocks below the image: DC of the previous block in the MCU
                            let dc = row_blocks.last().map(|b| b[0]).unwrap_or(prev_dc);
                            for _ in 0..c.h {
                                let mut b = [0i16; 64];
                                b[0] = dc;
                                blocks.push(b);
                            }
                        }
                        for b in blocks {
                            prev_dc = b[0];
                            row_blocks.push(b);
                        }
                    }
                    for b in &row_blocks {
                        encode_block(&mut bw, b, last_dc[ci], &dctbl[c.td], &actbl[c.td]);
                        last_dc[ci] = b[0] as i32;
                    }
                }
            }
        }
    }
    bw.flush();
    let mut out = bw.out;
    out.extend_from_slice(&[0xff, 0xd9]);
    Ok(out)
}

fn emit_dht(out: &mut Vec<u8>, index: u8, bits: &[u8; 17], vals: &[u8]) {
    let n: usize = bits[1..].iter().map(|&b| b as usize).sum();
    out.extend_from_slice(&[0xff, 0xc4]);
    out.extend_from_slice(&((n + 19) as u16).to_be_bytes());
    out.push(index);
    out.extend_from_slice(&bits[1..]);
    out.extend_from_slice(&vals[..n]);
}

/// `rgb_ycc_start`: eight sections of 256 entries.
fn rgb_ycc_table() -> Vec<i64> {
    fn fix(x: f64) -> i64 {
        (x * 65536.0 + 0.5) as i64
    }
    let one_half = 1i64 << 15;
    let cbcr_offset = 128i64 << 16;
    let mut t = vec![0i64; 2048];
    for i in 0..256i64 {
        let u = i as usize;
        t[u] = fix(0.29900) * i;
        t[u + 256] = fix(0.58700) * i;
        t[u + 512] = fix(0.11400) * i + one_half;
        t[u + 768] = -fix(0.16874) * i;
        t[u + 1024] = -fix(0.33126) * i;
        t[u + 1280] = fix(0.50000) * i + cbcr_offset + one_half - 1;
        t[u + 1536] = -fix(0.41869) * i;
        t[u + 1792] = -fix(0.08131) * i;
    }
    t
}
