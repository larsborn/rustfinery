//! Lossy (VP8) decoding: port of `src/dec/vp8_dec.c`, `tree_dec.c`, `quant_dec.c`,
//! `frame_dec.c`, the VP8 part of `src/utils/bit_reader*` (BITS = 56, as on x86-64),
//! `src/dsp/dec.c` and the fancy upsampler of `src/dec/io_dec.c` / `src/dsp/upsampling.c`
//! (libwebp 1.6.0, plain C paths, no threads, no dithering, no cropping or scaling).
//!
//! The row pipeline of libwebp is replaced by whole-frame passes: reconstruction uses only
//! unfiltered samples and the in-loop filter does not feed back into prediction, so filtering
//! the complete frame in macroblock order afterwards gives the same samples.

use super::tables::{BMODES_PROBA, COEFFS_PROBA0, COEFFS_UPDATE_PROBA};
use super::Status;

const BPS: usize = 32;
const YUV_SIZE: usize = BPS * 17 + BPS * 9;
const Y_OFF: usize = BPS + 8;
const U_OFF: usize = Y_OFF + BPS * 16 + BPS;
const V_OFF: usize = U_OFF + 16;

const NUM_MB_SEGMENTS: usize = 4;
const NUM_REF_LF_DELTAS: usize = 4;
const NUM_MODE_LF_DELTAS: usize = 4;
const NUM_TYPES: usize = 4;
const NUM_BANDS: usize = 8;
const NUM_CTX: usize = 3;
const NUM_PROBAS: usize = 11;

const B_DC_PRED: u8 = 0;
const B_TM_PRED: u8 = 1;
const B_VE_PRED: u8 = 2;
const B_HE_PRED: u8 = 3;
const B_RD_PRED: u8 = 4;
const B_VR_PRED: u8 = 5;
const B_LD_PRED: u8 = 6;
const B_VL_PRED: u8 = 7;
const B_HD_PRED: u8 = 8;
const B_HU_PRED: u8 = 9;
const DC_PRED: u8 = B_DC_PRED;
const V_PRED: u8 = B_VE_PRED;
const H_PRED: u8 = B_HE_PRED;
const TM_PRED: u8 = B_TM_PRED;
const B_DC_PRED_NOTOP: u8 = 4;
const B_DC_PRED_NOLEFT: u8 = 5;
const B_DC_PRED_NOTOPLEFT: u8 = 6;

pub const VP8_FRAME_HEADER_SIZE: usize = 10;

const K_BANDS: [usize; 17] = [0, 1, 2, 3, 6, 4, 5, 6, 6, 6, 6, 6, 6, 6, 6, 7, 0];
const K_ZIGZAG: [usize; 16] = [0, 1, 4, 8, 5, 2, 3, 6, 9, 12, 13, 10, 7, 11, 14, 15];
const K_CAT3: &[u8] = &[173, 148, 140];
const K_CAT4: &[u8] = &[176, 155, 140, 135];
const K_CAT5: &[u8] = &[180, 157, 141, 134, 130];
const K_CAT6: &[u8] = &[254, 254, 243, 230, 196, 177, 153, 140, 133, 130, 129];
const K_CAT3456: [&[u8]; 4] = [K_CAT3, K_CAT4, K_CAT5, K_CAT6];

const K_DC_TABLE: [u8; 128] = [
    4, 5, 6, 7, 8, 9, 10, 10, 11, 12, 13, 14, 15, 16, 17, 17, 18, 19, 20, 20, 21, 21, 22, 22, 23, 23, 24, 25, 25, 26, 27, 28,
    29, 30, 31, 32, 33, 34, 35, 36, 37, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56,
    57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85,
    86, 87, 88, 89, 91, 93, 95, 96, 98, 100, 101, 102, 104, 106, 108, 110, 112, 114, 116, 118, 122, 124, 126, 128, 130, 132,
    134, 136, 138, 140, 143, 145, 148, 151, 154, 157,
];

const K_AC_TABLE: [u16; 128] = [
    4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35,
    36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 60, 62, 64, 66, 68, 70, 72,
    74, 76, 78, 80, 82, 84, 86, 88, 90, 92, 94, 96, 98, 100, 102, 104, 106, 108, 110, 112, 114, 116, 119, 122, 125, 128, 131,
    134, 137, 140, 143, 146, 149, 152, 155, 158, 161, 164, 167, 170, 173, 177, 181, 185, 189, 193, 197, 201, 205, 209, 213,
    217, 221, 225, 229, 234, 239, 245, 249, 254, 259, 264, 269, 274, 279, 284,
];

const K_SCAN: [usize; 16] = [
    0, 4, 8, 12, 4 * BPS, 4 + 4 * BPS, 8 + 4 * BPS, 12 + 4 * BPS, 8 * BPS, 4 + 8 * BPS, 8 + 8 * BPS, 12 + 8 * BPS, 12 * BPS,
    4 + 12 * BPS, 8 + 12 * BPS, 12 + 12 * BPS,
];

// ---------------------------------------------------------------------------------------------
// Boolean decoder (BITS = 56)

const BITS: i32 = 56;

#[derive(Clone)]
struct BoolReader<'a> {
    value: u64,
    range: u32,
    bits: i32,
    buf: &'a [u8],
    pos: usize,
    max: usize,
    eof: bool,
}

impl<'a> BoolReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        let size = buf.len();
        let mut br = BoolReader { value: 0, range: 255 - 1, bits: -8, buf, pos: 0, max: if size >= 8 { size - 8 + 1 } else { 0 }, eof: false };
        br.load_new_bytes();
        br
    }

    fn load_final_bytes(&mut self) {
        if self.pos < self.buf.len() {
            self.bits += 8;
            self.value = (self.buf[self.pos] as u64) | (self.value << 8);
            self.pos += 1;
        } else if !self.eof {
            self.value <<= 8;
            self.bits += 8;
            self.eof = true;
        } else {
            self.bits = 0;
        }
    }

    #[inline]
    fn load_new_bytes(&mut self) {
        if self.pos < self.max {
            let mut b = [0u8; 8];
            b.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
            let bits = u64::from_be_bytes(b) >> (64 - BITS);
            self.pos += (BITS >> 3) as usize;
            self.value = bits | (self.value << BITS);
            self.bits += BITS;
        } else {
            self.load_final_bytes();
        }
    }

    #[inline]
    fn get_bit(&mut self, prob: u32) -> u32 {
        let mut range = self.range;
        if self.bits < 0 {
            self.load_new_bytes();
        }
        let pos = self.bits;
        let split = (range * prob) >> 8;
        let value = (self.value >> pos) as u32;
        let bit = value > split;
        if bit {
            range -= split;
            self.value = self.value.wrapping_sub(((split + 1) as u64) << pos);
        } else {
            range = split + 1;
        }
        let shift = 7 ^ (31 - range.leading_zeros()) as i32;
        range <<= shift;
        self.bits -= shift;
        self.range = range - 1;
        bit as u32
    }

    #[inline]
    fn get_signed(&mut self, v: i32) -> i32 {
        if self.bits < 0 {
            self.load_new_bytes();
        }
        let pos = self.bits;
        let split = self.range >> 1;
        let value = (self.value >> pos) as u32;
        let mask = (split.wrapping_sub(value) as i32) >> 31;
        self.bits -= 1;
        self.range = self.range.wrapping_add(mask as u32);
        self.range |= 1;
        self.value = self.value.wrapping_sub((((split + 1) & mask as u32) as u64) << pos);
        (v ^ mask) - mask
    }

    fn get_value(&mut self, bits: u32) -> u32 {
        let mut v = 0u32;
        let mut bits = bits;
        while bits > 0 {
            bits -= 1;
            v |= self.get_bit(0x80) << bits;
        }
        v
    }

    fn get(&mut self) -> u32 {
        self.get_value(1)
    }

    fn get_signed_value(&mut self, bits: u32) -> i32 {
        let value = self.get_value(bits) as i32;
        if self.get() != 0 {
            -value
        } else {
            value
        }
    }
}

// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct FInfo {
    f_limit: u8,
    f_ilevel: u8,
    f_inner: u8,
    hev_thresh: u8,
}

#[derive(Clone, Copy, Default)]
struct QuantMatrix {
    y1: [i32; 2],
    y2: [i32; 2],
    uv: [i32; 2],
}

#[derive(Clone, Copy, Default)]
struct Mb {
    nz: u8,
    nz_dc: u8,
}

#[derive(Clone)]
struct MbData {
    coeffs: [i16; 384],
    is_i4x4: bool,
    imodes: [u8; 16],
    uvmode: u8,
    non_zero_y: u32,
    non_zero_uv: u32,
    skip: u8,
    segment: u8,
}

impl Default for MbData {
    fn default() -> Self {
        MbData { coeffs: [0; 384], is_i4x4: false, imodes: [0; 16], uvmode: 0, non_zero_y: 0, non_zero_uv: 0, skip: 0, segment: 0 }
    }
}

struct SegmentHeader {
    use_segment: bool,
    update_map: bool,
    absolute_delta: bool,
    quantizer: [i8; NUM_MB_SEGMENTS],
    filter_strength: [i8; NUM_MB_SEGMENTS],
}

struct FilterHeader {
    simple: bool,
    level: i32,
    sharpness: i32,
    use_lf_delta: bool,
    ref_lf_delta: [i32; NUM_REF_LF_DELTAS],
    mode_lf_delta: [i32; NUM_MODE_LF_DELTAS],
}

/// `VP8CheckSignature`.
fn check_signature(data: &[u8]) -> bool {
    data.len() >= 3 && data[0] == 0x9d && data[1] == 0x01 && data[2] == 0x2a
}

/// `VP8GetInfo`.
pub fn get_info(data: &[u8], chunk_size: usize) -> Option<(i32, i32)> {
    if data.len() < VP8_FRAME_HEADER_SIZE || !check_signature(&data[3..]) {
        return None;
    }
    let bits = data[0] as u32 | ((data[1] as u32) << 8) | ((data[2] as u32) << 16);
    let key_frame = bits & 1 == 0;
    let w = (((data[7] as i32) << 8) | data[6] as i32) & 0x3fff;
    let h = (((data[9] as i32) << 8) | data[8] as i32) & 0x3fff;
    if !key_frame || ((bits >> 1) & 7) > 3 || (bits >> 4) & 1 == 0 || (bits >> 5) as usize >= chunk_size || w == 0 || h == 0 {
        return None;
    }
    Some((w, h))
}

struct Decoder<'a> {
    br: BoolReader<'a>,
    parts: Vec<BoolReader<'a>>,
    num_parts_minus_one: usize,
    width: usize,
    height: usize,
    mb_w: usize,
    mb_h: usize,
    segment_hdr: SegmentHeader,
    filter_hdr: FilterHeader,
    filter_type: u8,
    dqm: [QuantMatrix; NUM_MB_SEGMENTS],
    segments: [u8; 3],
    bands: Vec<u8>, // [NUM_TYPES][NUM_BANDS][NUM_CTX][NUM_PROBAS]
    use_skip_proba: bool,
    skip_p: u8,
}

fn clip(v: i32, m: i32) -> i32 {
    if v < 0 {
        0
    } else if v > m {
        m
    } else {
        v
    }
}

/// `VP8GetHeaders`.
fn get_headers(data: &[u8]) -> Result<Decoder<'_>, Status> {
    let mut buf = data;
    if buf.len() < 4 {
        return Err(Status::NotEnoughData); // "Truncated header."
    }
    let bits = buf[0] as u32 | ((buf[1] as u32) << 8) | ((buf[2] as u32) << 16);
    let key_frame = bits & 1 == 0;
    let profile = (bits >> 1) & 7;
    let show = (bits >> 4) & 1;
    let partition_length = (bits >> 5) as usize;
    if profile > 3 {
        return Err(Status::BitstreamError); // "Incorrect keyframe parameters."
    }
    if show == 0 {
        return Err(Status::UnsupportedFeature); // "Frame not displayable."
    }
    buf = &buf[3..];
    let (mut width, mut height) = (0usize, 0usize);
    if key_frame {
        if buf.len() < 7 {
            return Err(Status::NotEnoughData); // "cannot parse picture header"
        }
        if !check_signature(buf) {
            return Err(Status::BitstreamError); // "Bad code word"
        }
        width = ((((buf[4] as u32) << 8) | buf[3] as u32) & 0x3fff) as usize;
        height = ((((buf[6] as u32) << 8) | buf[5] as u32) & 0x3fff) as usize;
        buf = &buf[7..];
    }
    if partition_length > buf.len() {
        return Err(Status::NotEnoughData); // "bad partition length"
    }
    let br = BoolReader::new(&buf[..partition_length]);
    let rest = &buf[partition_length..];
    let mut dec = Decoder {
        br,
        parts: Vec::new(),
        num_parts_minus_one: 0,
        width,
        height,
        mb_w: (width + 15) >> 4,
        mb_h: (height + 15) >> 4,
        segment_hdr: SegmentHeader { use_segment: false, update_map: false, absolute_delta: true, quantizer: [0; 4], filter_strength: [0; 4] },
        filter_hdr: FilterHeader { simple: false, level: 0, sharpness: 0, use_lf_delta: false, ref_lf_delta: [0; 4], mode_lf_delta: [0; 4] },
        filter_type: 0,
        dqm: [QuantMatrix::default(); NUM_MB_SEGMENTS],
        segments: [255; 3],
        bands: vec![0; NUM_TYPES * NUM_BANDS * NUM_CTX * NUM_PROBAS],
        use_skip_proba: false,
        skip_p: 0,
    };
    let br = &mut dec.br;
    if key_frame {
        let _colorspace = br.get();
        let _clamp_type = br.get();
    }
    // ParseSegmentHeader
    {
        let hdr = &mut dec.segment_hdr;
        hdr.use_segment = br.get() != 0;
        if hdr.use_segment {
            hdr.update_map = br.get() != 0;
            if br.get() != 0 {
                hdr.absolute_delta = br.get() != 0;
                for s in 0..NUM_MB_SEGMENTS {
                    hdr.quantizer[s] = if br.get() != 0 { br.get_signed_value(7) as i8 } else { 0 };
                }
                for s in 0..NUM_MB_SEGMENTS {
                    hdr.filter_strength[s] = if br.get() != 0 { br.get_signed_value(6) as i8 } else { 0 };
                }
            }
            if hdr.update_map {
                for s in 0..3 {
                    dec.segments[s] = if br.get() != 0 { br.get_value(8) as u8 } else { 255 };
                }
            }
        } else {
            hdr.update_map = false;
        }
        if br.eof {
            return Err(Status::BitstreamError); // "cannot parse segment header"
        }
    }
    // ParseFilterHeader
    {
        let hdr = &mut dec.filter_hdr;
        hdr.simple = br.get() != 0;
        hdr.level = br.get_value(6) as i32;
        hdr.sharpness = br.get_value(3) as i32;
        hdr.use_lf_delta = br.get() != 0;
        if hdr.use_lf_delta && br.get() != 0 {
            for i in 0..NUM_REF_LF_DELTAS {
                if br.get() != 0 {
                    hdr.ref_lf_delta[i] = br.get_signed_value(6);
                }
            }
            for i in 0..NUM_MODE_LF_DELTAS {
                if br.get() != 0 {
                    hdr.mode_lf_delta[i] = br.get_signed_value(6);
                }
            }
        }
        dec.filter_type = if hdr.level == 0 {
            0
        } else if hdr.simple {
            1
        } else {
            2
        };
        if br.eof {
            return Err(Status::BitstreamError); // "cannot parse filter header"
        }
    }
    // ParsePartitions
    {
        dec.num_parts_minus_one = (1usize << br.get_value(2)) - 1;
        let last_part = dec.num_parts_minus_one;
        let size = rest.len();
        if size < 3 * last_part {
            return Err(Status::NotEnoughData); // "cannot parse partitions"
        }
        let mut part_start = last_part * 3;
        let mut size_left = size - last_part * 3;
        for p in 0..last_part {
            let sz = &rest[3 * p..];
            let mut psize = sz[0] as usize | ((sz[1] as usize) << 8) | ((sz[2] as usize) << 16);
            if psize > size_left {
                psize = size_left;
            }
            dec.parts.push(BoolReader::new(&rest[part_start..part_start + psize]));
            part_start += psize;
            size_left -= psize;
        }
        dec.parts.push(BoolReader::new(&rest[part_start..part_start + size_left]));
        if part_start >= size {
            return Err(Status::NotEnoughData); // "cannot parse partitions"
        }
    }
    // VP8ParseQuant
    {
        let base_q0 = br.get_value(7) as i32;
        let mut delta = || if br.get() != 0 { br.get_signed_value(4) } else { 0 };
        let dqy1_dc = delta();
        let dqy2_dc = delta();
        let dqy2_ac = delta();
        let dquv_dc = delta();
        let dquv_ac = delta();
        let hdr = &dec.segment_hdr;
        for i in 0..NUM_MB_SEGMENTS {
            let q;
            if hdr.use_segment {
                let mut qq = hdr.quantizer[i] as i32;
                if !hdr.absolute_delta {
                    qq += base_q0;
                }
                q = qq;
            } else if i > 0 {
                dec.dqm[i] = dec.dqm[0];
                continue;
            } else {
                q = base_q0;
            }
            let m = &mut dec.dqm[i];
            m.y1[0] = K_DC_TABLE[clip(q + dqy1_dc, 127) as usize] as i32;
            m.y1[1] = K_AC_TABLE[clip(q, 127) as usize] as i32;
            m.y2[0] = K_DC_TABLE[clip(q + dqy2_dc, 127) as usize] as i32 * 2;
            m.y2[1] = (K_AC_TABLE[clip(q + dqy2_ac, 127) as usize] as i32 * 101581) >> 16;
            if m.y2[1] < 8 {
                m.y2[1] = 8;
            }
            m.uv[0] = K_DC_TABLE[clip(q + dquv_dc, 117) as usize] as i32;
            m.uv[1] = K_AC_TABLE[clip(q + dquv_ac, 127) as usize] as i32;
        }
    }
    if !key_frame {
        return Err(Status::UnsupportedFeature); // "Not a key frame."
    }
    let br = &mut dec.br;
    br.get(); // ignore the value of 'update_proba'
    // VP8ParseProba
    for i in 0..NUM_TYPES * NUM_BANDS * NUM_CTX * NUM_PROBAS {
        dec.bands[i] = if br.get_bit(COEFFS_UPDATE_PROBA[i] as u32) != 0 { br.get_value(8) as u8 } else { COEFFS_PROBA0[i] };
    }
    dec.use_skip_proba = br.get() != 0;
    if dec.use_skip_proba {
        dec.skip_p = br.get_value(8) as u8;
    }
    Ok(dec)
}

#[inline]
fn proba_index(t: usize, n: usize, ctx: usize) -> usize {
    ((t * NUM_BANDS + K_BANDS[n]) * NUM_CTX + ctx) * NUM_PROBAS
}

fn get_large_value(br: &mut BoolReader, bands: &[u8], p: usize) -> i32 {
    let v;
    if br.get_bit(bands[p + 3] as u32) == 0 {
        if br.get_bit(bands[p + 4] as u32) == 0 {
            v = 2;
        } else {
            v = 3 + br.get_bit(bands[p + 5] as u32) as i32;
        }
    } else if br.get_bit(bands[p + 6] as u32) == 0 {
        if br.get_bit(bands[p + 7] as u32) == 0 {
            v = 5 + br.get_bit(159) as i32;
        } else {
            let mut vv = 7 + 2 * br.get_bit(165) as i32;
            vv += br.get_bit(145) as i32;
            v = vv;
        }
    } else {
        let bit1 = br.get_bit(bands[p + 8] as u32) as usize;
        let bit0 = br.get_bit(bands[p + 9 + bit1] as u32) as usize;
        let cat = 2 * bit1 + bit0;
        let mut vv = 0i32;
        for &tab in K_CAT3456[cat] {
            vv += vv + br.get_bit(tab as u32) as i32;
        }
        v = vv + 3 + (8 << cat);
    }
    v
}

/// `GetCoeffsFast`: returns the position of the last non-zero coefficient plus one.
fn get_coeffs(br: &mut BoolReader, bands: &[u8], t: usize, ctx: usize, dq: [i32; 2], n0: usize, out: &mut [i16]) -> usize {
    let mut n = n0;
    let mut p = proba_index(t, n, ctx);
    while n < 16 {
        if br.get_bit(bands[p] as u32) == 0 {
            return n;
        }
        while br.get_bit(bands[p + 1] as u32) == 0 {
            n += 1;
            p = proba_index(t, n, 0);
            if n == 16 {
                return 16;
            }
        }
        let v;
        if br.get_bit(bands[p + 2] as u32) == 0 {
            v = 1;
            p = proba_index(t, n + 1, 1);
        } else {
            v = get_large_value(br, bands, p);
            p = proba_index(t, n + 1, 2);
        }
        let dqv = if n > 0 { dq[1] } else { dq[0] };
        out[K_ZIGZAG[n]] = (br.get_signed(v).wrapping_mul(dqv)) as i16;
        n += 1;
    }
    16
}

#[inline]
fn nz_code_bits(nz_coeffs: u32, nz: usize, dc_nz: bool) -> u32 {
    (nz_coeffs << 2) | if nz > 3 { 3 } else if nz > 1 { 2 } else { dc_nz as u32 }
}

fn transform_wht(input: &[i16; 16], out: &mut [i16]) {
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
    let mut o = 0usize;
    for i in 0..4 {
        let dc = tmp[i * 4] + 3;
        let a0 = dc + tmp[3 + i * 4];
        let a1 = tmp[1 + i * 4] + tmp[2 + i * 4];
        let a2 = tmp[1 + i * 4] - tmp[2 + i * 4];
        let a3 = dc - tmp[3 + i * 4];
        out[o] = ((a0 + a1) >> 3) as i16;
        out[o + 16] = ((a3 + a2) >> 3) as i16;
        out[o + 32] = ((a0 - a1) >> 3) as i16;
        out[o + 48] = ((a3 - a2) >> 3) as i16;
        o += 64;
    }
}

/// `ParseResiduals`: returns true when the macroblock has no non-zero coefficient.
fn parse_residuals(dec: &Decoder, mb: &mut Mb, left: &mut Mb, block: &mut MbData, token_br: &mut BoolReader) -> bool {
    let q = dec.dqm[block.segment as usize];
    let bands = &dec.bands[..];
    let dst = &mut block.coeffs;
    dst.fill(0);
    let first;
    let ac_type;
    if !block.is_i4x4 {
        let mut dc = [0i16; 16];
        let ctx = (mb.nz_dc + left.nz_dc) as usize;
        let nz = get_coeffs(token_br, bands, 1, ctx, q.y2, 0, &mut dc);
        let v = (nz > 0) as u8;
        mb.nz_dc = v;
        left.nz_dc = v;
        if nz > 1 {
            transform_wht(&dc, dst);
        } else {
            let dc0 = ((dc[0] as i32 + 3) >> 3) as i16;
            let mut i = 0;
            while i < 256 {
                dst[i] = dc0;
                i += 16;
            }
        }
        first = 1;
        ac_type = 0;
    } else {
        first = 0;
        ac_type = 3;
    }
    let mut tnz = (mb.nz & 0x0f) as u32;
    let mut lnz = (left.nz & 0x0f) as u32;
    let mut non_zero_y = 0u32;
    let mut d = 0usize;
    for _y in 0..4 {
        let mut l = lnz & 1;
        let mut nz_coeffs = 0u32;
        for _x in 0..4 {
            let ctx = (l + (tnz & 1)) as usize;
            let nz = get_coeffs(token_br, bands, ac_type, ctx, q.y1, first, &mut dst[d..d + 16]);
            l = (nz > first) as u32;
            tnz = ((tnz >> 1) | (l << 7)) & 0xff;
            nz_coeffs = nz_code_bits(nz_coeffs, nz, dst[d] != 0);
            d += 16;
        }
        tnz >>= 4;
        lnz = ((lnz >> 1) | (l << 7)) & 0xff;
        non_zero_y = (non_zero_y << 8) | nz_coeffs;
    }
    let mut out_t_nz = tnz;
    let mut out_l_nz = lnz >> 4;
    let mut non_zero_uv = 0u32;
    let mut ch = 0;
    while ch < 4 {
        let mut nz_coeffs = 0u32;
        tnz = (mb.nz as u32) >> (4 + ch);
        lnz = (left.nz as u32) >> (4 + ch);
        for _y in 0..2 {
            let mut l = lnz & 1;
            for _x in 0..2 {
                let ctx = (l + (tnz & 1)) as usize;
                let nz = get_coeffs(token_br, bands, 2, ctx, q.uv, 0, &mut dst[d..d + 16]);
                l = (nz > 0) as u32;
                tnz = ((tnz >> 1) | (l << 3)) & 0xff;
                nz_coeffs = nz_code_bits(nz_coeffs, nz, dst[d] != 0);
                d += 16;
            }
            tnz >>= 2;
            lnz = ((lnz >> 1) | (l << 5)) & 0xff;
        }
        non_zero_uv |= nz_coeffs << (4 * ch);
        out_t_nz |= (tnz << 4) << ch;
        out_l_nz |= (lnz & 0xf0) << ch;
        ch += 2;
    }
    mb.nz = out_t_nz as u8;
    left.nz = out_l_nz as u8;
    block.non_zero_y = non_zero_y;
    block.non_zero_uv = non_zero_uv;
    (non_zero_y | non_zero_uv) == 0
}

fn parse_intra_mode(br: &mut BoolReader, dec: &Decoder, top: &mut [u8], left: &mut [u8; 4], block: &mut MbData) {
    if dec.segment_hdr.update_map {
        block.segment = if br.get_bit(dec.segments[0] as u32) == 0 {
            br.get_bit(dec.segments[1] as u32) as u8
        } else {
            br.get_bit(dec.segments[2] as u32) as u8 + 2
        };
    } else {
        block.segment = 0;
    }
    if dec.use_skip_proba {
        block.skip = br.get_bit(dec.skip_p as u32) as u8;
    }
    block.is_i4x4 = br.get_bit(145) == 0;
    if !block.is_i4x4 {
        let ymode = if br.get_bit(156) != 0 {
            if br.get_bit(128) != 0 {
                TM_PRED
            } else {
                H_PRED
            }
        } else if br.get_bit(163) != 0 {
            V_PRED
        } else {
            DC_PRED
        };
        block.imodes[0] = ymode;
        top[..4].fill(ymode);
        left.fill(ymode);
    } else {
        for y in 0..4 {
            let mut ymode = left[y];
            for x in 0..4 {
                let prob = &BMODES_PROBA[(top[x] as usize * 10 + ymode as usize) * 9..][..9];
                let g = |br: &mut BoolReader, i: usize| br.get_bit(prob[i] as u32) == 0;
                ymode = if g(br, 0) {
                    B_DC_PRED
                } else if g(br, 1) {
                    B_TM_PRED
                } else if g(br, 2) {
                    B_VE_PRED
                } else if g(br, 3) {
                    if g(br, 4) {
                        B_HE_PRED
                    } else if g(br, 5) {
                        B_RD_PRED
                    } else {
                        B_VR_PRED
                    }
                } else if g(br, 6) {
                    B_LD_PRED
                } else if g(br, 7) {
                    B_VL_PRED
                } else if g(br, 8) {
                    B_HD_PRED
                } else {
                    B_HU_PRED
                };
                top[x] = ymode;
            }
            block.imodes[4 * y..4 * y + 4].copy_from_slice(&top[..4]);
            left[y] = ymode;
        }
    }
    block.uvmode = if br.get_bit(142) == 0 {
        DC_PRED
    } else if br.get_bit(114) == 0 {
        V_PRED
    } else if br.get_bit(183) != 0 {
        TM_PRED
    } else {
        H_PRED
    };
}

// ---------------------------------------------------------------------------------------------
// DSP: transforms and intra predictors (on the 32-stride work buffer)

#[inline]
fn clip_8b(v: i32) -> u8 {
    if (v & !0xff) == 0 {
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

#[inline]
fn store(dst: &mut [u8], off: usize, x: usize, y: usize, v: i32) {
    let i = off + x + y * BPS;
    dst[i] = clip_8b(dst[i] as i32 + (v >> 3));
}

fn transform_one(input: &[i16], dst: &mut [u8], off: usize) {
    let mut c = [0i32; 16];
    for i in 0..4 {
        let a = input[i] as i32 + input[8 + i] as i32;
        let b = input[i] as i32 - input[8 + i] as i32;
        let cc = mul2(input[4 + i] as i32) - mul1(input[12 + i] as i32);
        let d = mul1(input[4 + i] as i32) + mul2(input[12 + i] as i32);
        c[4 * i] = a + d;
        c[4 * i + 1] = b + cc;
        c[4 * i + 2] = b - cc;
        c[4 * i + 3] = a - d;
    }
    for i in 0..4 {
        let dc = c[i] + 4;
        let a = dc + c[8 + i];
        let b = dc - c[8 + i];
        let cc = mul2(c[4 + i]) - mul1(c[12 + i]);
        let d = mul1(c[4 + i]) + mul2(c[12 + i]);
        store(dst, off, 0, i, a + d);
        store(dst, off, 1, i, b + cc);
        store(dst, off, 2, i, b - cc);
        store(dst, off, 3, i, a - d);
    }
}

fn transform_ac3(input: &[i16], dst: &mut [u8], off: usize) {
    let a = input[0] as i32 + 4;
    let c4 = mul2(input[4] as i32);
    let d4 = mul1(input[4] as i32);
    let c1 = mul2(input[1] as i32);
    let d1 = mul1(input[1] as i32);
    let mut store2 = |y: usize, dc: i32| {
        store(dst, off, 0, y, dc + d1);
        store(dst, off, 1, y, dc + c1);
        store(dst, off, 2, y, dc - c1);
        store(dst, off, 3, y, dc - d1);
    };
    store2(0, a + d4);
    store2(1, a + c4);
    store2(2, a - c4);
    store2(3, a - d4);
}

fn transform_dc(input: &[i16], dst: &mut [u8], off: usize) {
    let dc = input[0] as i32 + 4;
    for j in 0..4 {
        for i in 0..4 {
            store(dst, off, i, j, dc);
        }
    }
}

fn do_transform(bits: u32, src: &[i16], dst: &mut [u8], off: usize) {
    match bits >> 30 {
        3 => transform_one(src, dst, off),
        2 => transform_ac3(src, dst, off),
        1 => transform_dc(src, dst, off),
        _ => {}
    }
}

fn do_uv_transform(bits: u32, src: &[i16], dst: &mut [u8], off: usize) {
    if bits & 0xff != 0 {
        if bits & 0xaa != 0 {
            // TransformUV: two TransformTwo calls with do_two = 1
            transform_one(&src[0..], dst, off);
            transform_one(&src[16..], dst, off + 4);
            transform_one(&src[32..], dst, off + 4 * BPS);
            transform_one(&src[48..], dst, off + 4 * BPS + 4);
        } else {
            if src[0] != 0 {
                transform_dc(&src[0..], dst, off);
            }
            if src[16] != 0 {
                transform_dc(&src[16..], dst, off + 4);
            }
            if src[32] != 0 {
                transform_dc(&src[32..], dst, off + 4 * BPS);
            }
            if src[48] != 0 {
                transform_dc(&src[48..], dst, off + 4 * BPS + 4);
            }
        }
    }
}

fn true_motion(b: &mut [u8], off: usize, size: usize) {
    let top = off - BPS;
    let tl = b[top - 1] as i32;
    for y in 0..size {
        let left = b[off + y * BPS - 1] as i32;
        for x in 0..size {
            let v = b[top + x] as i32 + left - tl;
            b[off + y * BPS + x] = v.clamp(0, 255) as u8;
        }
    }
}

fn fill_block(b: &mut [u8], off: usize, size: usize, v: u8) {
    for j in 0..size {
        b[off + j * BPS..off + j * BPS + size].fill(v);
    }
}

fn pred_luma16(mode: u8, b: &mut [u8], off: usize) {
    match mode {
        0 => {
            let mut dc = 16u32;
            for j in 0..16 {
                dc += b[off + j * BPS - 1] as u32 + b[off + j - BPS] as u32;
            }
            fill_block(b, off, 16, (dc >> 5) as u8);
        }
        1 => true_motion(b, off, 16),
        2 => {
            for j in 0..16 {
                b.copy_within(off - BPS..off - BPS + 16, off + j * BPS);
            }
        }
        3 => {
            for j in 0..16 {
                let v = b[off + j * BPS - 1];
                b[off + j * BPS..off + j * BPS + 16].fill(v);
            }
        }
        4 => {
            let mut dc = 8u32;
            for j in 0..16 {
                dc += b[off + j * BPS - 1] as u32;
            }
            fill_block(b, off, 16, (dc >> 4) as u8);
        }
        5 => {
            let mut dc = 8u32;
            for i in 0..16 {
                dc += b[off + i - BPS] as u32;
            }
            fill_block(b, off, 16, (dc >> 4) as u8);
        }
        _ => fill_block(b, off, 16, 0x80),
    }
}

fn pred_chroma8(mode: u8, b: &mut [u8], off: usize) {
    match mode {
        0 => {
            let mut dc0 = 8u32;
            for i in 0..8 {
                dc0 += b[off + i - BPS] as u32 + b[off + i * BPS - 1] as u32;
            }
            fill_block(b, off, 8, (dc0 >> 4) as u8);
        }
        1 => true_motion(b, off, 8),
        2 => {
            for j in 0..8 {
                b.copy_within(off - BPS..off - BPS + 8, off + j * BPS);
            }
        }
        3 => {
            for j in 0..8 {
                let v = b[off + j * BPS - 1];
                b[off + j * BPS..off + j * BPS + 8].fill(v);
            }
        }
        4 => {
            // DC8uvNoTop
            let mut dc0 = 4u32;
            for i in 0..8 {
                dc0 += b[off + i * BPS - 1] as u32;
            }
            fill_block(b, off, 8, (dc0 >> 3) as u8);
        }
        5 => {
            // DC8uvNoLeft
            let mut dc0 = 4u32;
            for i in 0..8 {
                dc0 += b[off + i - BPS] as u32;
            }
            fill_block(b, off, 8, (dc0 >> 3) as u8);
        }
        _ => fill_block(b, off, 8, 0x80),
    }
}

#[inline]
fn avg3(a: i32, b: i32, c: i32) -> u8 {
    ((a + 2 * b + c + 2) >> 2) as u8
}

#[inline]
fn avg2(a: i32, b: i32) -> u8 {
    ((a + b + 1) >> 1) as u8
}

fn pred_luma4(mode: u8, b: &mut [u8], off: usize) {
    let at = |b: &[u8], x: isize, y: isize| -> i32 { b[(off as isize + x + y * BPS as isize) as usize] as i32 };
    macro_rules! dst {
        ($x:expr, $y:expr) => {
            b[off + $x + $y * BPS]
        };
    }
    match mode {
        0 => {
            // DC4
            let mut dc = 4u32;
            for i in 0..4 {
                dc += at(b, i, -1) as u32 + at(b, -1, i) as u32;
            }
            fill_block(b, off, 4, (dc >> 3) as u8);
        }
        1 => true_motion(b, off, 4),
        2 => {
            // VE4
            let vals = [
                avg3(at(b, -1, -1), at(b, 0, -1), at(b, 1, -1)),
                avg3(at(b, 0, -1), at(b, 1, -1), at(b, 2, -1)),
                avg3(at(b, 1, -1), at(b, 2, -1), at(b, 3, -1)),
                avg3(at(b, 2, -1), at(b, 3, -1), at(b, 4, -1)),
            ];
            for i in 0..4 {
                b[off + i * BPS..off + i * BPS + 4].copy_from_slice(&vals);
            }
        }
        3 => {
            // HE4
            let a = at(b, -1, -1);
            let bb = at(b, -1, 0);
            let c = at(b, -1, 1);
            let d = at(b, -1, 2);
            let e = at(b, -1, 3);
            let rows = [avg3(a, bb, c), avg3(bb, c, d), avg3(c, d, e), avg3(d, e, e)];
            for (i, &v) in rows.iter().enumerate() {
                b[off + i * BPS..off + i * BPS + 4].fill(v);
            }
        }
        4 => {
            // RD4
            let i = at(b, -1, 0);
            let j = at(b, -1, 1);
            let k = at(b, -1, 2);
            let l = at(b, -1, 3);
            let x = at(b, -1, -1);
            let a = at(b, 0, -1);
            let bb = at(b, 1, -1);
            let c = at(b, 2, -1);
            let d = at(b, 3, -1);
            dst!(0, 3) = avg3(j, k, l);
            let v = avg3(i, j, k);
            dst!(1, 3) = v;
            dst!(0, 2) = v;
            let v = avg3(x, i, j);
            dst!(2, 3) = v;
            dst!(1, 2) = v;
            dst!(0, 1) = v;
            let v = avg3(a, x, i);
            dst!(3, 3) = v;
            dst!(2, 2) = v;
            dst!(1, 1) = v;
            dst!(0, 0) = v;
            let v = avg3(bb, a, x);
            dst!(3, 2) = v;
            dst!(2, 1) = v;
            dst!(1, 0) = v;
            let v = avg3(c, bb, a);
            dst!(3, 1) = v;
            dst!(2, 0) = v;
            dst!(3, 0) = avg3(d, c, bb);
        }
        5 => {
            // VR4
            let i = at(b, -1, 0);
            let j = at(b, -1, 1);
            let k = at(b, -1, 2);
            let x = at(b, -1, -1);
            let a = at(b, 0, -1);
            let bb = at(b, 1, -1);
            let c = at(b, 2, -1);
            let d = at(b, 3, -1);
            let v = avg2(x, a);
            dst!(0, 0) = v;
            dst!(1, 2) = v;
            let v = avg2(a, bb);
            dst!(1, 0) = v;
            dst!(2, 2) = v;
            let v = avg2(bb, c);
            dst!(2, 0) = v;
            dst!(3, 2) = v;
            dst!(3, 0) = avg2(c, d);
            dst!(0, 3) = avg3(k, j, i);
            dst!(0, 2) = avg3(j, i, x);
            let v = avg3(i, x, a);
            dst!(0, 1) = v;
            dst!(1, 3) = v;
            let v = avg3(x, a, bb);
            dst!(1, 1) = v;
            dst!(2, 3) = v;
            let v = avg3(a, bb, c);
            dst!(2, 1) = v;
            dst!(3, 3) = v;
            dst!(3, 1) = avg3(bb, c, d);
        }
        6 => {
            // LD4
            let a = at(b, 0, -1);
            let bb = at(b, 1, -1);
            let c = at(b, 2, -1);
            let d = at(b, 3, -1);
            let e = at(b, 4, -1);
            let f = at(b, 5, -1);
            let g = at(b, 6, -1);
            let h = at(b, 7, -1);
            dst!(0, 0) = avg3(a, bb, c);
            let v = avg3(bb, c, d);
            dst!(1, 0) = v;
            dst!(0, 1) = v;
            let v = avg3(c, d, e);
            dst!(2, 0) = v;
            dst!(1, 1) = v;
            dst!(0, 2) = v;
            let v = avg3(d, e, f);
            dst!(3, 0) = v;
            dst!(2, 1) = v;
            dst!(1, 2) = v;
            dst!(0, 3) = v;
            let v = avg3(e, f, g);
            dst!(3, 1) = v;
            dst!(2, 2) = v;
            dst!(1, 3) = v;
            let v = avg3(f, g, h);
            dst!(3, 2) = v;
            dst!(2, 3) = v;
            dst!(3, 3) = avg3(g, h, h);
        }
        7 => {
            // VL4
            let a = at(b, 0, -1);
            let bb = at(b, 1, -1);
            let c = at(b, 2, -1);
            let d = at(b, 3, -1);
            let e = at(b, 4, -1);
            let f = at(b, 5, -1);
            let g = at(b, 6, -1);
            let h = at(b, 7, -1);
            dst!(0, 0) = avg2(a, bb);
            let v = avg2(bb, c);
            dst!(1, 0) = v;
            dst!(0, 2) = v;
            let v = avg2(c, d);
            dst!(2, 0) = v;
            dst!(1, 2) = v;
            let v = avg2(d, e);
            dst!(3, 0) = v;
            dst!(2, 2) = v;
            dst!(0, 1) = avg3(a, bb, c);
            let v = avg3(bb, c, d);
            dst!(1, 1) = v;
            dst!(0, 3) = v;
            let v = avg3(c, d, e);
            dst!(2, 1) = v;
            dst!(1, 3) = v;
            let v = avg3(d, e, f);
            dst!(3, 1) = v;
            dst!(2, 3) = v;
            dst!(3, 2) = avg3(e, f, g);
            dst!(3, 3) = avg3(f, g, h);
        }
        8 => {
            // HD4
            let i = at(b, -1, 0);
            let j = at(b, -1, 1);
            let k = at(b, -1, 2);
            let l = at(b, -1, 3);
            let x = at(b, -1, -1);
            let a = at(b, 0, -1);
            let bb = at(b, 1, -1);
            let c = at(b, 2, -1);
            let v = avg2(i, x);
            dst!(0, 0) = v;
            dst!(2, 1) = v;
            let v = avg2(j, i);
            dst!(0, 1) = v;
            dst!(2, 2) = v;
            let v = avg2(k, j);
            dst!(0, 2) = v;
            dst!(2, 3) = v;
            dst!(0, 3) = avg2(l, k);
            dst!(3, 0) = avg3(a, bb, c);
            dst!(2, 0) = avg3(x, a, bb);
            let v = avg3(i, x, a);
            dst!(1, 0) = v;
            dst!(3, 1) = v;
            let v = avg3(j, i, x);
            dst!(1, 1) = v;
            dst!(3, 2) = v;
            let v = avg3(k, j, i);
            dst!(1, 2) = v;
            dst!(3, 3) = v;
            dst!(1, 3) = avg3(l, k, j);
        }
        _ => {
            // HU4
            let i = at(b, -1, 0);
            let j = at(b, -1, 1);
            let k = at(b, -1, 2);
            let l = at(b, -1, 3);
            dst!(0, 0) = avg2(i, j);
            let v = avg2(j, k);
            dst!(2, 0) = v;
            dst!(0, 1) = v;
            let v = avg2(k, l);
            dst!(2, 1) = v;
            dst!(0, 2) = v;
            dst!(1, 0) = avg3(i, j, k);
            let v = avg3(j, k, l);
            dst!(3, 0) = v;
            dst!(1, 1) = v;
            let v = avg3(k, l, l);
            dst!(3, 1) = v;
            dst!(1, 2) = v;
            let l8 = l as u8;
            dst!(3, 2) = l8;
            dst!(2, 2) = l8;
            dst!(0, 3) = l8;
            dst!(1, 3) = l8;
            dst!(2, 3) = l8;
            dst!(3, 3) = l8;
        }
    }
}

fn check_mode(mb_x: usize, mb_y: usize, mode: u8) -> u8 {
    if mode == B_DC_PRED {
        if mb_x == 0 {
            if mb_y == 0 {
                B_DC_PRED_NOTOPLEFT
            } else {
                B_DC_PRED_NOLEFT
            }
        } else if mb_y == 0 {
            B_DC_PRED_NOTOP
        } else {
            B_DC_PRED
        }
    } else {
        mode
    }
}

// ---------------------------------------------------------------------------------------------
// Loop filter

#[inline]
fn sclip1(v: i32) -> i32 {
    v.clamp(-128, 127)
}
#[inline]
fn sclip2(v: i32) -> i32 {
    v.clamp(-16, 15)
}
#[inline]
fn uclip1(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

#[inline]
fn px(p: &[u8], o: usize, k: isize, step: usize) -> i32 {
    p[(o as isize + k * step as isize) as usize] as i32
}

fn do_filter2(p: &mut [u8], o: usize, step: usize) {
    let p1 = px(p, o, -2, step);
    let p0 = px(p, o, -1, step);
    let q0 = px(p, o, 0, step);
    let q1 = px(p, o, 1, step);
    let a = 3 * (q0 - p0) + sclip1(p1 - q1);
    let a1 = sclip2((a + 4) >> 3);
    let a2 = sclip2((a + 3) >> 3);
    p[o - step] = uclip1(p0 + a2);
    p[o] = uclip1(q0 - a1);
}

fn do_filter4(p: &mut [u8], o: usize, step: usize) {
    let p1 = px(p, o, -2, step);
    let p0 = px(p, o, -1, step);
    let q0 = px(p, o, 0, step);
    let q1 = px(p, o, 1, step);
    let a = 3 * (q0 - p0);
    let a1 = sclip2((a + 4) >> 3);
    let a2 = sclip2((a + 3) >> 3);
    let a3 = (a1 + 1) >> 1;
    p[o - 2 * step] = uclip1(p1 + a3);
    p[o - step] = uclip1(p0 + a2);
    p[o] = uclip1(q0 - a1);
    p[o + step] = uclip1(q1 - a3);
}

fn do_filter6(p: &mut [u8], o: usize, step: usize) {
    let p2 = px(p, o, -3, step);
    let p1 = px(p, o, -2, step);
    let p0 = px(p, o, -1, step);
    let q0 = px(p, o, 0, step);
    let q1 = px(p, o, 1, step);
    let q2 = px(p, o, 2, step);
    let a = sclip1(3 * (q0 - p0) + sclip1(p1 - q1));
    let a1 = (27 * a + 63) >> 7;
    let a2 = (18 * a + 63) >> 7;
    let a3 = (9 * a + 63) >> 7;
    p[o - 3 * step] = uclip1(p2 + a3);
    p[o - 2 * step] = uclip1(p1 + a2);
    p[o - step] = uclip1(p0 + a1);
    p[o] = uclip1(q0 - a1);
    p[o + step] = uclip1(q1 - a2);
    p[o + 2 * step] = uclip1(q2 - a3);
}

fn hev(p: &[u8], o: usize, step: usize, thresh: i32) -> bool {
    let p1 = px(p, o, -2, step);
    let p0 = px(p, o, -1, step);
    let q0 = px(p, o, 0, step);
    let q1 = px(p, o, 1, step);
    (p1 - p0).abs() > thresh || (q1 - q0).abs() > thresh
}

fn needs_filter(p: &[u8], o: usize, step: usize, t: i32) -> bool {
    let p1 = px(p, o, -2, step);
    let p0 = px(p, o, -1, step);
    let q0 = px(p, o, 0, step);
    let q1 = px(p, o, 1, step);
    4 * (p0 - q0).abs() + (p1 - q1).abs() <= t
}

fn needs_filter2(p: &[u8], o: usize, step: usize, t: i32, it: i32) -> bool {
    let p3 = px(p, o, -4, step);
    let p2 = px(p, o, -3, step);
    let p1 = px(p, o, -2, step);
    let p0 = px(p, o, -1, step);
    let q0 = px(p, o, 0, step);
    let q1 = px(p, o, 1, step);
    let q2 = px(p, o, 2, step);
    let q3 = px(p, o, 3, step);
    if 4 * (p0 - q0).abs() + (p1 - q1).abs() > t {
        return false;
    }
    (p3 - p2).abs() <= it && (p2 - p1).abs() <= it && (p1 - p0).abs() <= it && (q3 - q2).abs() <= it && (q2 - q1).abs() <= it && (q1 - q0).abs() <= it
}

fn simple_filter16(p: &mut [u8], o: usize, hstride: usize, vstride: usize, thresh: i32) {
    let thresh2 = 2 * thresh + 1;
    for i in 0..16 {
        let q = o + i * vstride;
        if needs_filter(p, q, hstride, thresh2) {
            do_filter2(p, q, hstride);
        }
    }
}

fn filter_loop(p: &mut [u8], o: usize, hstride: usize, vstride: usize, size: usize, thresh: i32, ithresh: i32, hev_thresh: i32, six: bool) {
    let thresh2 = 2 * thresh + 1;
    for i in 0..size {
        let q = o + i * vstride;
        if needs_filter2(p, q, hstride, thresh2, ithresh) {
            if hev(p, q, hstride, hev_thresh) {
                do_filter2(p, q, hstride);
            } else if six {
                do_filter6(p, q, hstride);
            } else {
                do_filter4(p, q, hstride);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// YUV -> RGB

#[inline]
fn mult_hi(v: i32, coeff: i32) -> i32 {
    (v * coeff) >> 8
}

#[inline]
fn clip8(v: i32) -> u8 {
    const YUV_MASK2: i32 = (256 << 6) - 1;
    if (v & !YUV_MASK2) == 0 {
        (v >> 6) as u8
    } else if v < 0 {
        0
    } else {
        255
    }
}

#[inline]
fn yuv_to_rgba(y: i32, u: i32, v: i32, dst: &mut [u8]) {
    dst[0] = clip8(mult_hi(y, 19077) + mult_hi(v, 26149) - 14234);
    dst[1] = clip8(mult_hi(y, 19077) - mult_hi(u, 6419) - mult_hi(v, 13320) + 8708);
    dst[2] = clip8(mult_hi(y, 19077) + mult_hi(u, 33050) - 17685);
    dst[3] = 0xff;
}

/// `UpsampleRgbaLinePair_C`.
#[allow(clippy::too_many_arguments)]
fn upsample_line_pair(top_y: &[u8], bottom_y: Option<&[u8]>, top_u: &[u8], top_v: &[u8], cur_u: &[u8], cur_v: &[u8], top_dst: &mut [u8], mut bottom_dst: Option<&mut [u8]>, len: usize) {
    let load = |u: u8, v: u8| -> u32 { u as u32 | ((v as u32) << 16) };
    let last_pixel_pair = (len - 1) >> 1;
    let mut tl_uv = load(top_u[0], top_v[0]);
    let mut l_uv = load(cur_u[0], cur_v[0]);
    {
        let uv0 = (3u32.wrapping_mul(tl_uv).wrapping_add(l_uv).wrapping_add(0x00020002)) >> 2;
        yuv_to_rgba(top_y[0] as i32, (uv0 & 0xff) as i32, (uv0 >> 16) as i32, &mut top_dst[0..4]);
    }
    if let (Some(by), Some(bd)) = (bottom_y, bottom_dst.as_deref_mut()) {
        let uv0 = (3u32.wrapping_mul(l_uv).wrapping_add(tl_uv).wrapping_add(0x00020002)) >> 2;
        yuv_to_rgba(by[0] as i32, (uv0 & 0xff) as i32, (uv0 >> 16) as i32, &mut bd[0..4]);
    }
    for x in 1..=last_pixel_pair {
        let t_uv = load(top_u[x], top_v[x]);
        let uv = load(cur_u[x], cur_v[x]);
        let avg = tl_uv.wrapping_add(t_uv).wrapping_add(l_uv).wrapping_add(uv).wrapping_add(0x00080008);
        let diag_12 = (avg.wrapping_add(2u32.wrapping_mul(t_uv.wrapping_add(l_uv)))) >> 3;
        let diag_03 = (avg.wrapping_add(2u32.wrapping_mul(tl_uv.wrapping_add(uv)))) >> 3;
        {
            let uv0 = (diag_12.wrapping_add(tl_uv)) >> 1;
            let uv1 = (diag_03.wrapping_add(t_uv)) >> 1;
            let i0 = 2 * x - 1;
            yuv_to_rgba(top_y[i0] as i32, (uv0 & 0xff) as i32, (uv0 >> 16) as i32, &mut top_dst[4 * i0..4 * i0 + 4]);
            yuv_to_rgba(top_y[i0 + 1] as i32, (uv1 & 0xff) as i32, (uv1 >> 16) as i32, &mut top_dst[4 * i0 + 4..4 * i0 + 8]);
        }
        if let (Some(by), Some(bd)) = (bottom_y, bottom_dst.as_deref_mut()) {
            let uv0 = (diag_03.wrapping_add(l_uv)) >> 1;
            let uv1 = (diag_12.wrapping_add(uv)) >> 1;
            let i0 = 2 * x - 1;
            yuv_to_rgba(by[i0] as i32, (uv0 & 0xff) as i32, (uv0 >> 16) as i32, &mut bd[4 * i0..4 * i0 + 4]);
            yuv_to_rgba(by[i0 + 1] as i32, (uv1 & 0xff) as i32, (uv1 >> 16) as i32, &mut bd[4 * i0 + 4..4 * i0 + 8]);
        }
        tl_uv = t_uv;
        l_uv = uv;
    }
    if len & 1 == 0 {
        {
            let uv0 = (3u32.wrapping_mul(tl_uv).wrapping_add(l_uv).wrapping_add(0x00020002)) >> 2;
            yuv_to_rgba(top_y[len - 1] as i32, (uv0 & 0xff) as i32, (uv0 >> 16) as i32, &mut top_dst[4 * (len - 1)..4 * len]);
        }
        if let (Some(by), Some(bd)) = (bottom_y, bottom_dst.as_deref_mut()) {
            let uv0 = (3u32.wrapping_mul(l_uv).wrapping_add(tl_uv).wrapping_add(0x00020002)) >> 2;
            yuv_to_rgba(by[len - 1] as i32, (uv0 & 0xff) as i32, (uv0 >> 16) as i32, &mut bd[4 * (len - 1)..4 * len]);
        }
    }
}

// ---------------------------------------------------------------------------------------------

/// Decodes a VP8 bitstream (the payload after the `VP8 ` chunk header, up to the end of the
/// frame data) and the optional ALPH payload into RGBA (`width * height * 4`).
pub fn decode(data: &[u8], alpha_data: Option<&[u8]>) -> Result<(usize, usize, Vec<u8>), Status> {
    let mut dec = get_headers(data)?;
    let (width, height) = (dec.width, dec.height);
    if width == 0 || height == 0 {
        return Err(Status::InvalidParam); // WebPAllocateDecBuffer
    }
    let (mb_w, mb_h) = (dec.mb_w, dec.mb_h);
    let y_stride = 16 * mb_w;
    let uv_stride = 8 * mb_w;
    let mut yp = vec![0u8; y_stride * 16 * mb_h];
    let mut up = vec![0u8; uv_stride * 8 * mb_h];
    let mut vp = vec![0u8; uv_stride * 8 * mb_h];

    // PrecomputeFilterStrengths
    let mut fstrengths = [[FInfo::default(); 2]; NUM_MB_SEGMENTS];
    if dec.filter_type > 0 {
        let hdr = &dec.filter_hdr;
        for (s, fs) in fstrengths.iter_mut().enumerate() {
            let mut base_level;
            if dec.segment_hdr.use_segment {
                base_level = dec.segment_hdr.filter_strength[s] as i32;
                if !dec.segment_hdr.absolute_delta {
                    base_level += hdr.level;
                }
            } else {
                base_level = hdr.level;
            }
            for (i4x4, info) in fs.iter_mut().enumerate() {
                let mut level = base_level;
                if hdr.use_lf_delta {
                    level += hdr.ref_lf_delta[0];
                    if i4x4 == 1 {
                        level += hdr.mode_lf_delta[0];
                    }
                }
                level = level.clamp(0, 63);
                if level > 0 {
                    let mut ilevel = level;
                    if hdr.sharpness > 0 {
                        if hdr.sharpness > 4 {
                            ilevel >>= 2;
                        } else {
                            ilevel >>= 1;
                        }
                        if ilevel > 9 - hdr.sharpness {
                            ilevel = 9 - hdr.sharpness;
                        }
                    }
                    if ilevel < 1 {
                        ilevel = 1;
                    }
                    info.f_ilevel = ilevel as u8;
                    info.f_limit = (2 * level + ilevel) as u8;
                    info.hev_thresh = if level >= 40 {
                        2
                    } else if level >= 15 {
                        1
                    } else {
                        0
                    };
                } else {
                    info.f_limit = 0;
                }
                info.f_inner = i4x4 as u8;
            }
        }
    }

    let mut f_info = vec![FInfo::default(); if dec.filter_type > 0 { mb_w * mb_h } else { 0 }];
    let mut intra_t = vec![B_DC_PRED; 4 * mb_w];
    let mut mb_info = vec![Mb::default(); mb_w + 1]; // [0] is the left context
    let mut mb_data = vec![MbData::default(); mb_w];
    let mut yuv_t = vec![[0u8; 32]; mb_w];
    let mut yuv_b = vec![0u8; YUV_SIZE];
    let mut br = dec.br.clone();
    let mut parts = std::mem::take(&mut dec.parts);

    for mb_y in 0..mb_h {
        let pi = mb_y & dec.num_parts_minus_one;
        // VP8ParseIntraModeRow
        let mut intra_l = [B_DC_PRED; 4];
        for mb_x in 0..mb_w {
            parse_intra_mode(&mut br, &dec, &mut intra_t[4 * mb_x..4 * mb_x + 4], &mut intra_l, &mut mb_data[mb_x]);
        }
        if br.eof {
            return Err(Status::NotEnoughData); // "Premature end-of-partition0 encountered."
        }
        // VP8InitScanline was done at the end of the previous row
        mb_info[0] = Mb::default();
        for mb_x in 0..mb_w {
            let token_br = &mut parts[pi];
            let block = &mut mb_data[mb_x];
            let mut skip = if dec.use_skip_proba { block.skip != 0 } else { false };
            if !skip {
                let (left, rest) = mb_info.split_at_mut(1);
                skip = parse_residuals(&dec, &mut rest[mb_x], &mut left[0], block, token_br);
            } else {
                mb_info[0].nz = 0;
                mb_info[mb_x + 1].nz = 0;
                if !block.is_i4x4 {
                    mb_info[0].nz_dc = 0;
                    mb_info[mb_x + 1].nz_dc = 0;
                }
                block.non_zero_y = 0;
                block.non_zero_uv = 0;
            }
            if dec.filter_type > 0 {
                let mut fi = fstrengths[block.segment as usize][block.is_i4x4 as usize];
                fi.f_inner |= (!skip) as u8;
                f_info[mb_y * mb_w + mb_x] = fi;
            }
            if token_br.eof {
                return Err(Status::NotEnoughData); // "Premature end-of-file encountered."
            }
        }
        // ReconstructRow
        reconstruct_row(&dec, mb_y, &mb_data, &mut yuv_b, &mut yuv_t, &mut yp, &mut up, &mut vp);
    }

    // Filtering, in macroblock order.
    if dec.filter_type > 0 {
        for mb_y in 0..mb_h {
            for mb_x in 0..mb_w {
                let fi = f_info[mb_y * mb_w + mb_x];
                let limit = fi.f_limit as i32;
                if limit == 0 {
                    continue;
                }
                let ilevel = fi.f_ilevel as i32;
                let yo = mb_y * 16 * y_stride + mb_x * 16;
                if dec.filter_type == 1 {
                    if mb_x > 0 {
                        simple_filter16(&mut yp, yo, 1, y_stride, limit + 4);
                    }
                    if fi.f_inner != 0 {
                        for k in 1..4 {
                            simple_filter16(&mut yp, yo + 4 * k, 1, y_stride, limit);
                        }
                    }
                    if mb_y > 0 {
                        simple_filter16(&mut yp, yo, y_stride, 1, limit + 4);
                    }
                    if fi.f_inner != 0 {
                        for k in 1..4 {
                            simple_filter16(&mut yp, yo + 4 * k * y_stride, y_stride, 1, limit);
                        }
                    }
                } else {
                    let uo = mb_y * 8 * uv_stride + mb_x * 8;
                    let hev_t = fi.hev_thresh as i32;
                    if mb_x > 0 {
                        filter_loop(&mut yp, yo, 1, y_stride, 16, limit + 4, ilevel, hev_t, true);
                        filter_loop(&mut up, uo, 1, uv_stride, 8, limit + 4, ilevel, hev_t, true);
                        filter_loop(&mut vp, uo, 1, uv_stride, 8, limit + 4, ilevel, hev_t, true);
                    }
                    if fi.f_inner != 0 {
                        for k in 1..4 {
                            filter_loop(&mut yp, yo + 4 * k, 1, y_stride, 16, limit, ilevel, hev_t, false);
                        }
                        filter_loop(&mut up, uo + 4, 1, uv_stride, 8, limit, ilevel, hev_t, false);
                        filter_loop(&mut vp, uo + 4, 1, uv_stride, 8, limit, ilevel, hev_t, false);
                    }
                    if mb_y > 0 {
                        filter_loop(&mut yp, yo, y_stride, 1, 16, limit + 4, ilevel, hev_t, true);
                        filter_loop(&mut up, uo, uv_stride, 1, 8, limit + 4, ilevel, hev_t, true);
                        filter_loop(&mut vp, uo, uv_stride, 1, 8, limit + 4, ilevel, hev_t, true);
                    }
                    if fi.f_inner != 0 {
                        for k in 1..4 {
                            filter_loop(&mut yp, yo + 4 * k * y_stride, y_stride, 1, 16, limit, ilevel, hev_t, false);
                        }
                        filter_loop(&mut up, uo + 4 * uv_stride, uv_stride, 1, 8, limit, ilevel, hev_t, false);
                        filter_loop(&mut vp, uo + 4 * uv_stride, uv_stride, 1, 8, limit, ilevel, hev_t, false);
                    }
                }
            }
        }
    }

    // Alpha plane.
    let alpha_plane = match alpha_data {
        Some(a) => match super::alpha::decompress_alpha(a, width, height) {
            Some(p) => Some(p),
            None => return Err(Status::BitstreamError), // "Could not decode alpha data."
        },
        None => None,
    };

    // EmitFancyRGB over the whole picture.
    let mut out = vec![0u8; width * height * 4];
    let stride = width * 4;
    let yrow = |y: usize| &yp[y * y_stride..y * y_stride + width];
    let urow = |y: usize| &up[y * uv_stride..];
    let vrow = |y: usize| &vp[y * uv_stride..];
    upsample_line_pair(yrow(0), None, urow(0), vrow(0), urow(0), vrow(0), &mut out[0..stride], None, width);
    let mut y = 0usize;
    while y + 2 < height {
        let k = y / 2;
        let (a, b) = out.split_at_mut((y + 2) * stride);
        upsample_line_pair(yrow(y + 1), Some(yrow(y + 2)), urow(k), vrow(k), urow(k + 1), vrow(k + 1), &mut a[(y + 1) * stride..], Some(&mut b[..stride]), width);
        y += 2;
    }
    if height & 1 == 0 {
        let k = y / 2;
        upsample_line_pair(yrow(y + 1), None, urow(k), vrow(k), urow(k), vrow(k), &mut out[(y + 1) * stride..(y + 2) * stride], None, width);
    }
    if let Some(a) = alpha_plane {
        for (i, &av) in a.iter().enumerate() {
            out[4 * i + 3] = av;
        }
    }
    Ok((width, height, out))
}

#[allow(clippy::too_many_arguments)]
fn reconstruct_row(dec: &Decoder, mb_y: usize, mb_data: &[MbData], b: &mut [u8], yuv_t: &mut [[u8; 32]], yp: &mut [u8], up: &mut [u8], vp: &mut [u8]) {
    let mb_w = dec.mb_w;
    for j in 0..16 {
        b[Y_OFF + j * BPS - 1] = 129;
    }
    for j in 0..8 {
        b[U_OFF + j * BPS - 1] = 129;
        b[V_OFF + j * BPS - 1] = 129;
    }
    if mb_y > 0 {
        b[Y_OFF - 1 - BPS] = 129;
        b[U_OFF - 1 - BPS] = 129;
        b[V_OFF - 1 - BPS] = 129;
    } else {
        b[Y_OFF - BPS - 1..Y_OFF - BPS - 1 + 21].fill(127);
        b[U_OFF - BPS - 1..U_OFF - BPS - 1 + 9].fill(127);
        b[V_OFF - BPS - 1..V_OFF - BPS - 1 + 9].fill(127);
    }
    let y_stride = 16 * mb_w;
    let uv_stride = 8 * mb_w;
    for mb_x in 0..mb_w {
        let block = &mb_data[mb_x];
        if mb_x > 0 {
            for j in -1isize..16 {
                let o = (Y_OFF as isize + j * BPS as isize) as usize;
                b.copy_within(o + 12..o + 16, o - 4);
            }
            for j in -1isize..8 {
                let o = (U_OFF as isize + j * BPS as isize) as usize;
                b.copy_within(o + 4..o + 8, o - 4);
                let o = (V_OFF as isize + j * BPS as isize) as usize;
                b.copy_within(o + 4..o + 8, o - 4);
            }
        }
        let coeffs = &block.coeffs;
        let mut bits = block.non_zero_y;
        if mb_y > 0 {
            b[Y_OFF - BPS..Y_OFF - BPS + 16].copy_from_slice(&yuv_t[mb_x][0..16]);
            b[U_OFF - BPS..U_OFF - BPS + 8].copy_from_slice(&yuv_t[mb_x][16..24]);
            b[V_OFF - BPS..V_OFF - BPS + 8].copy_from_slice(&yuv_t[mb_x][24..32]);
        }
        if block.is_i4x4 {
            let tr = Y_OFF - BPS + 16;
            if mb_y > 0 {
                if mb_x >= mb_w - 1 {
                    let v = yuv_t[mb_x][15];
                    b[tr..tr + 4].fill(v);
                } else {
                    let t = yuv_t[mb_x + 1];
                    b[tr..tr + 4].copy_from_slice(&t[0..4]);
                }
            }
            for k in 1..4 {
                b.copy_within(tr..tr + 4, tr + k * 4 * BPS);
            }
            for n in 0..16 {
                let dst = Y_OFF + K_SCAN[n];
                pred_luma4(block.imodes[n], b, dst);
                do_transform(bits, &coeffs[n * 16..n * 16 + 16], b, dst);
                bits <<= 2;
            }
        } else {
            let pred_func = check_mode(mb_x, mb_y, block.imodes[0]);
            pred_luma16(pred_func, b, Y_OFF);
            if bits != 0 {
                for n in 0..16 {
                    do_transform(bits, &coeffs[n * 16..n * 16 + 16], b, Y_OFF + K_SCAN[n]);
                    bits <<= 2;
                }
            }
        }
        {
            let bits_uv = block.non_zero_uv;
            let pred_func = check_mode(mb_x, mb_y, block.uvmode);
            pred_chroma8(pred_func, b, U_OFF);
            pred_chroma8(pred_func, b, V_OFF);
            do_uv_transform(bits_uv, &coeffs[16 * 16..], b, U_OFF);
            do_uv_transform(bits_uv >> 8, &coeffs[20 * 16..], b, V_OFF);
        }
        if mb_y < dec.mb_h - 1 {
            let t = &mut yuv_t[mb_x];
            t[0..16].copy_from_slice(&b[Y_OFF + 15 * BPS..Y_OFF + 15 * BPS + 16]);
            t[16..24].copy_from_slice(&b[U_OFF + 7 * BPS..U_OFF + 7 * BPS + 8]);
            t[24..32].copy_from_slice(&b[V_OFF + 7 * BPS..V_OFF + 7 * BPS + 8]);
        }
        let yo = mb_y * 16 * y_stride + mb_x * 16;
        for j in 0..16 {
            yp[yo + j * y_stride..yo + j * y_stride + 16].copy_from_slice(&b[Y_OFF + j * BPS..Y_OFF + j * BPS + 16]);
        }
        let uo = mb_y * 8 * uv_stride + mb_x * 8;
        for j in 0..8 {
            up[uo + j * uv_stride..uo + j * uv_stride + 8].copy_from_slice(&b[U_OFF + j * BPS..U_OFF + j * BPS + 8]);
            vp[uo + j * uv_stride..uo + j * uv_stride + 8].copy_from_slice(&b[V_OFF + j * BPS..V_OFF + j * BPS + 8]);
        }
    }
}
