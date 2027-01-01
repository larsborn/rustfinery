//! Lossless (VP8L) decoding: port of `src/dec/vp8l_dec.c`, `src/utils/huffman_utils.c`, the
//! VP8L part of `src/utils/bit_reader_utils.c` and the inverse transforms of
//! `src/dsp/lossless.c` (libwebp 1.6.0, plain C paths).

use super::Status;

const NUM_ARGB_CACHE_ROWS: usize = 16;
const NUM_LITERAL_CODES: i32 = 256;
const NUM_LENGTH_CODES: i32 = 24;
const NUM_DISTANCE_CODES: i32 = 40;
const MAX_CACHE_BITS: u32 = 11;
const HUFFMAN_CODES_PER_META_CODE: usize = 5;
const DEFAULT_CODE_LENGTH: i32 = 8;
const MAX_ALLOWED_CODE_LENGTH: usize = 15;
const HUFFMAN_TABLE_BITS: i32 = 8;
const HUFFMAN_TABLE_MASK: u32 = (1 << HUFFMAN_TABLE_BITS) - 1;
const LENGTHS_TABLE_BITS: i32 = 7;
const LENGTHS_TABLE_MASK: u32 = (1 << LENGTHS_TABLE_BITS) - 1;
const HUFFMAN_PACKED_BITS: i32 = 6;
const HUFFMAN_PACKED_TABLE_SIZE: u32 = 1 << HUFFMAN_PACKED_BITS;
const MIN_HUFFMAN_BITS: u32 = 2;
const NUM_HUFFMAN_BITS: u32 = 3;
const MIN_TRANSFORM_BITS: u32 = 2;
const NUM_TRANSFORM_BITS: u32 = 3;
const NUM_CODE_LENGTH_CODES: usize = 19;
const CODE_LENGTH_LITERALS: i32 = 16;
const CODE_LENGTH_REPEAT_CODE: i32 = 16;
const CODE_LENGTH_EXTRA_BITS: [u32; 3] = [2, 3, 7];
const CODE_LENGTH_REPEAT_OFFSETS: [i32; 3] = [3, 3, 11];
const ARGB_BLACK: u32 = 0xff00_0000;
pub const VP8L_MAGIC_BYTE: u8 = 0x2f;
pub const VP8L_FRAME_HEADER_SIZE: usize = 5;
const VP8L_MAX_NUM_BIT_READ: u32 = 24;
const VP8L_LBITS: i32 = 64;
const VP8L_WBITS: i32 = 32;
const BITS_SPECIAL_MARKER: u32 = 0x100;
const PACKED_NON_LITERAL_CODE: i32 = 0;

const GREEN: usize = 0;
const RED: usize = 1;
const BLUE: usize = 2;
const ALPHA: usize = 3;
const DIST: usize = 4;

const ALPHABET_SIZE: [i32; HUFFMAN_CODES_PER_META_CODE] =
    [NUM_LITERAL_CODES + NUM_LENGTH_CODES, NUM_LITERAL_CODES, NUM_LITERAL_CODES, NUM_LITERAL_CODES, NUM_DISTANCE_CODES];
const LITERAL_MAP: [u8; HUFFMAN_CODES_PER_META_CODE] = [0, 1, 1, 1, 0];
const CODE_LENGTH_CODE_ORDER: [usize; NUM_CODE_LENGTH_CODES] = [17, 18, 0, 1, 2, 3, 4, 5, 16, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

const CODE_TO_PLANE_CODES: i32 = 120;
const CODE_TO_PLANE: [u8; 120] = [
    0x18, 0x07, 0x17, 0x19, 0x28, 0x06, 0x27, 0x29, 0x16, 0x1a, 0x26, 0x2a, 0x38, 0x05, 0x37, 0x39, 0x15, 0x1b, 0x36, 0x3a,
    0x25, 0x2b, 0x48, 0x04, 0x47, 0x49, 0x14, 0x1c, 0x35, 0x3b, 0x46, 0x4a, 0x24, 0x2c, 0x58, 0x45, 0x4b, 0x34, 0x3c, 0x03,
    0x57, 0x59, 0x13, 0x1d, 0x56, 0x5a, 0x23, 0x2d, 0x44, 0x4c, 0x55, 0x5b, 0x33, 0x3d, 0x68, 0x02, 0x67, 0x69, 0x12, 0x1e,
    0x66, 0x6a, 0x22, 0x2e, 0x54, 0x5c, 0x43, 0x4d, 0x65, 0x6b, 0x32, 0x3e, 0x78, 0x01, 0x77, 0x79, 0x53, 0x5d, 0x11, 0x1f,
    0x64, 0x6c, 0x42, 0x4e, 0x76, 0x7a, 0x21, 0x2f, 0x75, 0x7b, 0x31, 0x3f, 0x63, 0x6d, 0x52, 0x5e, 0x00, 0x74, 0x7c, 0x41,
    0x4f, 0x10, 0x20, 0x62, 0x6e, 0x30, 0x73, 0x7d, 0x51, 0x5f, 0x40, 0x72, 0x7e, 0x61, 0x6f, 0x50, 0x71, 0x7f, 0x60, 0x70,
];

const BIT_MASK: [u32; 25] = [
    0, 0x000001, 0x000003, 0x000007, 0x00000f, 0x00001f, 0x00003f, 0x00007f, 0x0000ff, 0x0001ff, 0x0003ff, 0x0007ff, 0x000fff,
    0x001fff, 0x003fff, 0x007fff, 0x00ffff, 0x01ffff, 0x03ffff, 0x07ffff, 0x0fffff, 0x1fffff, 0x3fffff, 0x7fffff, 0xffffff,
];

// ---------------------------------------------------------------------------------------------
// Bit reader

#[derive(Clone)]
pub struct BitReader<'a> {
    val: u64,
    buf: &'a [u8],
    len: usize,
    pos: usize,
    bit_pos: i32,
    pub eos: bool,
}

impl<'a> BitReader<'a> {
    pub fn new(start: &'a [u8]) -> Self {
        let length = start.len();
        let n = length.min(8);
        let mut value = 0u64;
        for (i, &b) in start[..n].iter().enumerate() {
            value |= (b as u64) << (8 * i);
        }
        BitReader { val: value, buf: start, len: length, pos: n, bit_pos: 0, eos: false }
    }

    #[inline]
    pub fn is_end_of_stream(&self) -> bool {
        self.eos || (self.pos == self.len && self.bit_pos > VP8L_LBITS)
    }

    fn set_end_of_stream(&mut self) {
        self.eos = true;
        self.bit_pos = 0;
    }

    fn shift_bytes(&mut self) {
        while self.bit_pos >= 8 && self.pos < self.len {
            self.val >>= 8;
            self.val |= (self.buf[self.pos] as u64) << (VP8L_LBITS - 8);
            self.pos += 1;
            self.bit_pos -= 8;
        }
        if self.is_end_of_stream() {
            self.set_end_of_stream();
        }
    }

    fn do_fill_bit_window(&mut self) {
        if self.pos + 8 < self.len {
            self.val >>= VP8L_WBITS;
            self.bit_pos -= VP8L_WBITS;
            let p = self.pos;
            let w = u32::from_le_bytes([self.buf[p], self.buf[p + 1], self.buf[p + 2], self.buf[p + 3]]);
            self.val |= (w as u64) << (VP8L_LBITS - VP8L_WBITS);
            self.pos += 4;
            return;
        }
        self.shift_bytes();
    }

    #[inline]
    pub fn fill_bit_window(&mut self) {
        if self.bit_pos >= VP8L_WBITS {
            self.do_fill_bit_window();
        }
    }

    #[inline]
    pub fn prefetch_bits(&self) -> u32 {
        (self.val >> (self.bit_pos & (VP8L_LBITS - 1))) as u32
    }

    #[inline]
    fn set_bit_pos(&mut self, val: i32) {
        self.bit_pos = val;
    }

    pub fn read_bits(&mut self, n_bits: u32) -> u32 {
        if !self.eos && n_bits <= VP8L_MAX_NUM_BIT_READ {
            let val = self.prefetch_bits() & BIT_MASK[n_bits as usize];
            self.bit_pos += n_bits as i32;
            self.shift_bytes();
            val
        } else {
            self.set_end_of_stream();
            0
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Huffman tables

#[derive(Clone, Copy, Default)]
struct HuffmanCode {
    bits: u8,
    value: u16,
}

#[derive(Clone, Copy, Default)]
struct HuffmanCode32 {
    bits: u32,
    value: u32,
}

fn get_next_key(key: u32, len: i32) -> u32 {
    let mut step = 1u32 << (len - 1);
    while key & step != 0 {
        step >>= 1;
    }
    if step != 0 {
        (key & (step - 1)) + step
    } else {
        key
    }
}

fn replicate_value(table: &mut [HuffmanCode], base: usize, step: usize, end: usize, code: HuffmanCode) {
    let mut end = end;
    loop {
        end -= step;
        table[base + end] = code;
        if end == 0 {
            break;
        }
    }
}

fn next_table_bit_size(count: &[i32; MAX_ALLOWED_CODE_LENGTH + 1], len: i32, root_bits: i32) -> i32 {
    let mut len = len;
    let mut left = 1i32 << (len - root_bits);
    while (len as usize) < MAX_ALLOWED_CODE_LENGTH {
        left -= count[len as usize];
        if left <= 0 {
            break;
        }
        len += 1;
        left <<= 1;
    }
    len - root_bits
}

/// `BuildHuffmanTable`: with `root` = None only validates and returns the size.
fn build_huffman_table(root: Option<(&mut Vec<HuffmanCode>, usize)>, root_bits: i32, code_lengths: &[i32]) -> i32 {
    let code_lengths_size = code_lengths.len();
    let mut total_size = 1i32 << root_bits;
    let mut count = [0i32; MAX_ALLOWED_CODE_LENGTH + 1];
    let mut offset = [0i32; MAX_ALLOWED_CODE_LENGTH + 1];
    for &l in code_lengths {
        if l as usize > MAX_ALLOWED_CODE_LENGTH || l < 0 {
            return 0;
        }
        count[l as usize] += 1;
    }
    if count[0] as usize == code_lengths_size {
        return 0;
    }
    offset[1] = 0;
    for len in 1..MAX_ALLOWED_CODE_LENGTH {
        if count[len] > (1 << len) {
            return 0;
        }
        offset[len + 1] = offset[len] + count[len];
    }
    let building = root.is_some();
    let mut sorted: Vec<u16> = if building { vec![0; code_lengths_size] } else { Vec::new() };
    for (symbol, &l) in code_lengths.iter().enumerate() {
        if l > 0 {
            if building {
                if offset[l as usize] as usize >= code_lengths_size {
                    return 0;
                }
                sorted[offset[l as usize] as usize] = symbol as u16;
            }
            offset[l as usize] += 1;
        }
    }
    if offset[MAX_ALLOWED_CODE_LENGTH] == 1 {
        if let Some((tables, base)) = root {
            let code = HuffmanCode { bits: 0, value: sorted[0] };
            replicate_value(tables, base, 1, total_size as usize, code);
        }
        return total_size;
    }
    let (mut tables_opt, root_base) = match root {
        Some((t, b)) => (Some(t), b),
        None => (None, 0),
    };
    let mut table = root_base; // next available space in table
    let mut low = 0xffff_ffffu32;
    let mask = (total_size - 1) as u32;
    let mut key = 0u32;
    let mut num_nodes = 1i32;
    let mut num_open = 1i32;
    let mut table_bits = root_bits;
    let mut table_size = 1i32 << table_bits;
    let mut symbol = 0usize;
    let mut step = 2usize;
    let mut len = 1i32;
    while len <= root_bits {
        num_open <<= 1;
        num_nodes += num_open;
        num_open -= count[len as usize];
        if num_open < 0 {
            return 0;
        }
        if let Some(tables) = tables_opt.as_deref_mut() {
            while count[len as usize] > 0 {
                let code = HuffmanCode { bits: len as u8, value: sorted[symbol] };
                symbol += 1;
                replicate_value(tables, table + key as usize, step, table_size as usize, code);
                key = get_next_key(key, len);
                count[len as usize] -= 1;
            }
        }
        len += 1;
        step <<= 1;
    }
    len = root_bits + 1;
    step = 2;
    while len as usize <= MAX_ALLOWED_CODE_LENGTH {
        num_open <<= 1;
        num_nodes += num_open;
        num_open -= count[len as usize];
        if num_open < 0 {
            return 0;
        }
        while count[len as usize] > 0 {
            if (key & mask) != low {
                if tables_opt.is_some() {
                    table += table_size as usize;
                }
                table_bits = next_table_bit_size(&count, len, root_bits);
                table_size = 1 << table_bits;
                total_size += table_size;
                low = key & mask;
                if let Some(tables) = tables_opt.as_deref_mut() {
                    tables[root_base + low as usize] =
                        HuffmanCode { bits: (table_bits + root_bits) as u8, value: ((table - root_base) - low as usize) as u16 };
                }
            }
            if let Some(tables) = tables_opt.as_deref_mut() {
                let code = HuffmanCode { bits: (len - root_bits) as u8, value: sorted[symbol] };
                symbol += 1;
                replicate_value(tables, table + (key >> root_bits) as usize, step, table_size as usize, code);
            }
            key = get_next_key(key, len);
            count[len as usize] -= 1;
        }
        len += 1;
        step <<= 1;
    }
    if num_nodes != 2 * offset[MAX_ALLOWED_CODE_LENGTH] - 1 {
        return 0;
    }
    total_size
}

/// `VP8LBuildHuffmanTable`: appends the table to `tables` (when given) and returns its size
/// and start offset.
fn vp8l_build_huffman_table(tables: Option<&mut Vec<HuffmanCode>>, root_bits: i32, code_lengths: &[i32]) -> (i32, usize) {
    let total_size = build_huffman_table(None, root_bits, code_lengths);
    match tables {
        None => (total_size, 0),
        Some(_) if total_size == 0 => (0, 0),
        Some(t) => {
            let base = t.len();
            t.resize(base + total_size as usize, HuffmanCode::default());
            build_huffman_table(Some((t, base)), root_bits, code_lengths);
            (total_size, base)
        }
    }
}

#[derive(Clone)]
struct HTreeGroup {
    htrees: [usize; HUFFMAN_CODES_PER_META_CODE],
    is_trivial_literal: bool,
    literal_arb: u32,
    is_trivial_code: bool,
    use_packed_table: bool,
    packed_table: Vec<HuffmanCode32>,
}

#[derive(Clone, Default)]
struct Metadata {
    color_cache_size: usize,
    color_cache: Vec<u32>,
    color_cache_shift: u32,
    huffman_subsample_bits: u32,
    huffman_xsize: u32,
    huffman_mask: i32,
    huffman_image: Vec<u32>,
    num_htree_groups: usize,
    htree_groups: Vec<HTreeGroup>,
    tables: Vec<HuffmanCode>,
}

impl Metadata {
    #[inline]
    fn group_for_pos(&self, x: i32, y: i32) -> usize {
        let bits = self.huffman_subsample_bits;
        if bits == 0 {
            return 0;
        }
        self.huffman_image[(self.huffman_xsize as usize) * ((y as u32 >> bits) as usize) + ((x as u32 >> bits) as usize)] as usize
    }

    #[inline]
    fn cache_insert(&mut self, argb: u32) {
        let key = (argb.wrapping_mul(0x1e35a7bd) >> self.color_cache_shift) as usize;
        self.color_cache[key] = argb;
    }
}

#[inline]
fn read_symbol(tables: &[HuffmanCode], base: usize, br: &mut BitReader) -> i32 {
    let mut val = br.prefetch_bits();
    let mut t = base + (val & HUFFMAN_TABLE_MASK) as usize;
    let nbits = tables[t].bits as i32 - HUFFMAN_TABLE_BITS;
    if nbits > 0 {
        br.set_bit_pos(br.bit_pos + HUFFMAN_TABLE_BITS);
        val = br.prefetch_bits();
        t += tables[t].value as usize;
        t += (val & ((1u32 << nbits) - 1)) as usize;
    }
    br.set_bit_pos(br.bit_pos + tables[t].bits as i32);
    tables[t].value as i32
}

#[inline]
fn read_packed_symbols(group: &HTreeGroup, br: &mut BitReader, dst: &mut u32) -> i32 {
    let val = br.prefetch_bits() & (HUFFMAN_PACKED_TABLE_SIZE - 1);
    let code = group.packed_table[val as usize];
    if code.bits < BITS_SPECIAL_MARKER {
        br.set_bit_pos(br.bit_pos + code.bits as i32);
        *dst = code.value;
        PACKED_NON_LITERAL_CODE
    } else {
        br.set_bit_pos(br.bit_pos + code.bits as i32 - BITS_SPECIAL_MARKER as i32);
        code.value as i32
    }
}

fn build_packed_table(group: &mut HTreeGroup, tables: &[HuffmanCode]) {
    let mut packed = vec![HuffmanCode32::default(); HUFFMAN_PACKED_TABLE_SIZE as usize];
    for code in 0..HUFFMAN_PACKED_TABLE_SIZE {
        let mut bits = code;
        let huff = &mut packed[code as usize];
        let hcode = tables[group.htrees[GREEN] + bits as usize];
        if hcode.value as i32 >= NUM_LITERAL_CODES {
            huff.bits = hcode.bits as u32 + BITS_SPECIAL_MARKER;
            huff.value = hcode.value as u32;
        } else {
            huff.bits = 0;
            huff.value = 0;
            let acc = |hc: HuffmanCode, shift: u32, huff: &mut HuffmanCode32| -> u32 {
                huff.bits += hc.bits as u32;
                huff.value |= (hc.value as u32) << shift;
                hc.bits as u32
            };
            bits >>= acc(hcode, 8, huff);
            bits >>= acc(tables[group.htrees[RED] + bits as usize], 16, huff);
            bits >>= acc(tables[group.htrees[BLUE] + bits as usize], 0, huff);
            let _ = acc(tables[group.htrees[ALPHA] + bits as usize], 24, huff);
        }
    }
    group.packed_table = packed;
}

// ---------------------------------------------------------------------------------------------
// Transforms

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TransformType {
    Predictor = 0,
    CrossColor = 1,
    SubtractGreen = 2,
    ColorIndexing = 3,
}

#[derive(Clone)]
struct Transform {
    ty: TransformType,
    bits: u32,
    xsize: i32,
    ysize: i32,
    data: Vec<u32>,
}

#[inline]
fn sub_sample_size(size: u32, bits: u32) -> u32 {
    (size + (1 << bits) - 1) >> bits
}

#[inline]
pub fn add_pixels(a: u32, b: u32) -> u32 {
    let ag = (a & 0xff00ff00).wrapping_add(b & 0xff00ff00);
    let rb = (a & 0x00ff00ff).wrapping_add(b & 0x00ff00ff);
    (ag & 0xff00ff00) | (rb & 0x00ff00ff)
}

#[inline]
fn average2(a0: u32, a1: u32) -> u32 {
    (((a0 ^ a1) & 0xfefefefe) >> 1).wrapping_add(a0 & a1)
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
fn add_sub_full(a: i32, b: i32, c: i32) -> u32 {
    clip255((a + b - c) as u32)
}

fn clamped_add_subtract_full(c0: u32, c1: u32, c2: u32) -> u32 {
    let a = add_sub_full((c0 >> 24) as i32, (c1 >> 24) as i32, (c2 >> 24) as i32);
    let r = add_sub_full(((c0 >> 16) & 0xff) as i32, ((c1 >> 16) & 0xff) as i32, ((c2 >> 16) & 0xff) as i32);
    let g = add_sub_full(((c0 >> 8) & 0xff) as i32, ((c1 >> 8) & 0xff) as i32, ((c2 >> 8) & 0xff) as i32);
    let b = add_sub_full((c0 & 0xff) as i32, (c1 & 0xff) as i32, (c2 & 0xff) as i32);
    (a << 24) | (r << 16) | (g << 8) | b
}

#[inline]
fn add_sub_half(a: i32, b: i32) -> u32 {
    clip255((a + (a - b) / 2) as u32)
}

fn clamped_add_subtract_half(c0: u32, c1: u32, c2: u32) -> u32 {
    let ave = average2(c0, c1);
    let a = add_sub_half((ave >> 24) as i32, (c2 >> 24) as i32);
    let r = add_sub_half(((ave >> 16) & 0xff) as i32, ((c2 >> 16) & 0xff) as i32);
    let g = add_sub_half(((ave >> 8) & 0xff) as i32, ((c2 >> 8) & 0xff) as i32);
    let b = add_sub_half((ave & 0xff) as i32, (c2 & 0xff) as i32);
    (a << 24) | (r << 16) | (g << 8) | b
}

#[inline]
fn sub3(a: i32, b: i32, c: i32) -> i32 {
    let pb = b - c;
    let pa = a - c;
    pb.abs() - pa.abs()
}

fn select(a: u32, b: u32, c: u32) -> u32 {
    let pa_minus_pb = sub3((a >> 24) as i32, (b >> 24) as i32, (c >> 24) as i32)
        + sub3(((a >> 16) & 0xff) as i32, ((b >> 16) & 0xff) as i32, ((c >> 16) & 0xff) as i32)
        + sub3(((a >> 8) & 0xff) as i32, ((b >> 8) & 0xff) as i32, ((c >> 8) & 0xff) as i32)
        + sub3((a & 0xff) as i32, (b & 0xff) as i32, (c & 0xff) as i32);
    if pa_minus_pb <= 0 {
        a
    } else {
        b
    }
}

/// Predictor `mode` for the pixel at `buf[pos]`, with the upper row at `buf[pos - width]`.
#[inline]
fn predict(mode: u32, buf: &[u32], pos: usize, width: usize) -> u32 {
    let left = buf[pos - 1];
    let top = pos - width;
    match mode {
        0 | 14 | 15 => ARGB_BLACK,
        1 => left,
        2 => buf[top],
        3 => buf[top + 1],
        4 => buf[top - 1],
        5 => average2(average2(left, buf[top + 1]), buf[top]),
        6 => average2(left, buf[top - 1]),
        7 => average2(left, buf[top]),
        8 => average2(buf[top - 1], buf[top]),
        9 => average2(buf[top], buf[top + 1]),
        10 => average2(average2(left, buf[top - 1]), average2(buf[top], buf[top + 1])),
        11 => select(buf[top], left, buf[top - 1]),
        12 => clamped_add_subtract_full(left, buf[top], buf[top - 1]),
        _ => clamped_add_subtract_half(left, buf[top], buf[top - 1]),
    }
}

/// `PredictorInverseTransform_C`: `input` holds the residuals of rows `y_start..y_end`,
/// `out` has the (already transformed) upper row at `out_base - width`.
fn predictor_inverse(t: &Transform, y_start: i32, y_end: i32, input: &[u32], out: &mut [u32], out_base: usize) {
    let width = t.xsize as usize;
    let mut y = y_start;
    let mut inp = 0usize;
    let mut o = out_base;
    if y == 0 {
        out[o] = add_pixels(input[0], ARGB_BLACK);
        for x in 1..width {
            out[o + x] = add_pixels(input[x], out[o + x - 1]);
        }
        inp += width;
        o += width;
        y += 1;
    }
    let tile_width = 1usize << t.bits;
    let mask = (tile_width - 1) as i32;
    let tiles_per_row = sub_sample_size(width as u32, t.bits) as usize;
    let mut pred_mode_base = ((y >> t.bits) as usize) * tiles_per_row;
    while y < y_end {
        let mut pred_mode_src = pred_mode_base;
        // First pixel follows the T (mode=2) mode.
        out[o] = add_pixels(input[inp], out[o - width]);
        let mut x = 1usize;
        while x < width {
            let mode = (t.data[pred_mode_src] >> 8) & 0xf;
            pred_mode_src += 1;
            let mut x_end = (x & !(tile_width - 1)) + tile_width;
            if x_end > width {
                x_end = width;
            }
            for xx in x..x_end {
                let pred = predict(mode, out, o + xx, width);
                out[o + xx] = add_pixels(input[inp + xx], pred);
            }
            x = x_end;
        }
        inp += width;
        o += width;
        y += 1;
        if (y & mask) == 0 {
            pred_mode_base += tiles_per_row;
        }
    }
}

fn add_green_to_blue_and_red(src: &[u32], dst: &mut [u32]) {
    for (d, &argb) in dst.iter_mut().zip(src.iter()) {
        let green = (argb >> 8) & 0xff;
        let mut red_blue = argb & 0x00ff00ff;
        red_blue = red_blue.wrapping_add((green << 16) | green);
        red_blue &= 0x00ff00ff;
        *d = (argb & 0xff00ff00) | red_blue;
    }
}

#[inline]
fn color_transform_delta(color_pred: i8, color: i8) -> i32 {
    (color_pred as i32 * color as i32) >> 5
}

fn color_space_inverse(t: &Transform, y_start: i32, y_end: i32, src: &[u32], dst: &mut [u32]) {
    let width = t.xsize as usize;
    let tile_width = 1usize << t.bits;
    let mask = (tile_width - 1) as i32;
    let tiles_per_row = sub_sample_size(width as u32, t.bits) as usize;
    let mut y = y_start;
    let mut pred_row = ((y >> t.bits) as usize) * tiles_per_row;
    let mut s = 0usize;
    while y < y_end {
        let mut pred = pred_row;
        let mut x = 0usize;
        while x < width {
            let code = t.data[pred];
            pred += 1;
            let g2r = (code & 0xff) as u8 as i8;
            let g2b = ((code >> 8) & 0xff) as u8 as i8;
            let r2b = ((code >> 16) & 0xff) as u8 as i8;
            let n = tile_width.min(width - x);
            for i in 0..n {
                let argb = src[s + x + i];
                let green = (argb >> 8) as u8 as i8;
                let red = argb >> 16;
                let mut new_red = (red & 0xff) as i32;
                let mut new_blue = (argb & 0xff) as i32;
                new_red += color_transform_delta(g2r, green);
                new_red &= 0xff;
                new_blue += color_transform_delta(g2b, green);
                new_blue += color_transform_delta(r2b, new_red as u8 as i8);
                new_blue &= 0xff;
                dst[s + x + i] = (argb & 0xff00ff00) | ((new_red as u32) << 16) | (new_blue as u32);
            }
            x += n;
        }
        s += width;
        y += 1;
        if (y & mask) == 0 {
            pred_row += tiles_per_row;
        }
    }
}

fn color_index_inverse(t: &Transform, y_start: i32, y_end: i32, src: &[u32], dst: &mut [u32]) {
    let bits_per_pixel = 8u32 >> t.bits;
    let width = t.xsize as usize;
    let color_map = &t.data;
    let mut s = 0usize;
    let mut d = 0usize;
    if bits_per_pixel < 8 {
        let pixels_per_byte = 1usize << t.bits;
        let count_mask = pixels_per_byte - 1;
        let bit_mask = (1u32 << bits_per_pixel) - 1;
        for _ in y_start..y_end {
            let mut packed = 0u32;
            for x in 0..width {
                if (x & count_mask) == 0 {
                    packed = (src[s] >> 8) & 0xff;
                    s += 1;
                }
                dst[d] = color_map[(packed & bit_mask) as usize];
                d += 1;
                packed >>= bits_per_pixel;
            }
        }
    } else {
        for _ in y_start..y_end {
            for _ in 0..width {
                dst[d] = color_map[((src[s] >> 8) & 0xff) as usize];
                s += 1;
                d += 1;
            }
        }
    }
}

/// `VP8LColorIndexInverseTransformAlpha`.
fn color_index_inverse_alpha(t: &Transform, y_start: i32, y_end: i32, src: &[u8], dst: &mut [u8]) {
    let bits_per_pixel = 8u32 >> t.bits;
    let width = t.xsize as usize;
    let color_map = &t.data;
    let mut s = 0usize;
    let mut d = 0usize;
    if bits_per_pixel < 8 {
        let pixels_per_byte = 1usize << t.bits;
        let count_mask = pixels_per_byte - 1;
        let bit_mask = (1u32 << bits_per_pixel) - 1;
        for _ in y_start..y_end {
            let mut packed = 0u32;
            for x in 0..width {
                if (x & count_mask) == 0 {
                    packed = src[s] as u32;
                    s += 1;
                }
                dst[d] = ((color_map[(packed & bit_mask) as usize] >> 8) & 0xff) as u8;
                d += 1;
                packed >>= bits_per_pixel;
            }
        }
    } else {
        for _ in y_start..y_end {
            for _ in 0..width {
                dst[d] = ((color_map[src[s] as usize] >> 8) & 0xff) as u8;
                s += 1;
                d += 1;
            }
        }
    }
}

/// `VP8LInverseTransform` writing rows `row_start..row_end` to `cache[out_base..]`; the row
/// before `out_base` holds the upper row for the predictor.
fn inverse_transform(t: &Transform, row_start: i32, row_end: i32, input: &[u32], cache: &mut [u32], out_base: usize) {
    let width = t.xsize as usize;
    let n = (row_end - row_start) as usize * width;
    match t.ty {
        TransformType::SubtractGreen => {
            add_green_to_blue_and_red(&input[..n], &mut cache[out_base..out_base + n]);
        }
        TransformType::Predictor => {
            predictor_inverse(t, row_start, row_end, input, cache, out_base);
            if row_end != t.ysize {
                let last = out_base + (row_end - row_start - 1) as usize * width;
                cache.copy_within(last..last + width, out_base - width);
            }
        }
        TransformType::CrossColor => {
            color_space_inverse(t, row_start, row_end, input, &mut cache[out_base..]);
        }
        TransformType::ColorIndexing => {
            color_index_inverse(t, row_start, row_end, input, &mut cache[out_base..]);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Decoder

/// Where decoded rows go after the inverse transforms.
pub enum Sink<'s> {
    /// No row processing (sub-images).
    None,
    /// RGBA output, `stride` bytes per row.
    Rgba { out: &'s mut [u8], stride: usize },
    /// Alpha plane output (green channel), with the ALPH filter.
    Alpha { out: &'s mut [u8], filter: u8 },
}

struct RowState {
    last_row: i32,
    last_out_row: i32,
    argb_cache: Vec<u32>, // final_width (top row) + final_width * NUM_ARGB_CACHE_ROWS
    final_width: usize,
    prev_line: Option<usize>, // offset of the previous alpha row in the output
}

pub struct Decoder<'a> {
    pub br: BitReader<'a>,
    pub status: Status,
    hdr: Metadata,
    transforms: Vec<Transform>,
    transforms_seen: u32,
    width: i32,
    height: i32,
    last_pixel: i32,
}

fn plane_code_to_distance(xsize: i32, plane_code: i32) -> i32 {
    if plane_code > CODE_TO_PLANE_CODES {
        plane_code - CODE_TO_PLANE_CODES
    } else {
        let dist_code = CODE_TO_PLANE[(plane_code - 1) as usize] as i32;
        let yoffset = dist_code >> 4;
        let xoffset = 8 - (dist_code & 0xf);
        let dist = yoffset * xsize + xoffset;
        if dist >= 1 {
            dist
        } else {
            1
        }
    }
}

#[inline]
fn get_copy_distance(distance_symbol: i32, br: &mut BitReader) -> i32 {
    if distance_symbol < 4 {
        return distance_symbol + 1;
    }
    let extra_bits = (distance_symbol - 2) >> 1;
    let offset = (2 + (distance_symbol & 1)) << extra_bits;
    offset + br.read_bits(extra_bits as u32) as i32 + 1
}

/// `VP8LCheckSignature`.
pub fn check_signature(data: &[u8]) -> bool {
    data.len() >= VP8L_FRAME_HEADER_SIZE && data[0] == VP8L_MAGIC_BYTE && (data[4] >> 5) == 0
}

fn read_image_info(br: &mut BitReader) -> Option<(i32, i32, bool)> {
    if br.read_bits(8) != VP8L_MAGIC_BYTE as u32 {
        return None;
    }
    let width = br.read_bits(14) as i32 + 1;
    let height = br.read_bits(14) as i32 + 1;
    let has_alpha = br.read_bits(1) != 0;
    if br.read_bits(3) != 0 {
        return None;
    }
    if br.eos {
        None
    } else {
        Some((width, height, has_alpha))
    }
}

/// `VP8LGetInfo`.
pub fn get_info(data: &[u8]) -> Option<(i32, i32, bool)> {
    if data.len() < VP8L_FRAME_HEADER_SIZE || !check_signature(data) {
        return None;
    }
    let mut br = BitReader::new(data);
    read_image_info(&mut br)
}

impl<'a> Decoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        Decoder {
            br: BitReader::new(data),
            status: Status::Ok,
            hdr: Metadata::default(),
            transforms: Vec::new(),
            transforms_seen: 0,
            width: 0,
            height: 0,
            last_pixel: 0,
        }
    }

    fn set_error(&mut self, error: Status) -> bool {
        if self.status == Status::Ok || self.status == Status::Suspended {
            self.status = error;
        }
        false
    }

    fn read_huffman_code_lengths(&mut self, code_length_code_lengths: &[i32], num_symbols: i32, code_lengths: &mut [i32]) -> bool {
        let mut ok = false;
        let mut tables: Vec<HuffmanCode> = Vec::new();
        let (size, _) = vp8l_build_huffman_table(Some(&mut tables), LENGTHS_TABLE_BITS, code_length_code_lengths);
        'end: {
            if size == 0 {
                break 'end;
            }
            let br = &mut self.br;
            let max_symbol_init;
            if br.read_bits(1) != 0 {
                let length_nbits = 2 + 2 * br.read_bits(3);
                max_symbol_init = 2 + br.read_bits(length_nbits) as i32;
                if max_symbol_init > num_symbols {
                    break 'end;
                }
            } else {
                max_symbol_init = num_symbols;
            }
            let mut max_symbol = max_symbol_init;
            let mut symbol = 0i32;
            let mut prev_code_len = DEFAULT_CODE_LENGTH;
            while symbol < num_symbols {
                if max_symbol == 0 {
                    break;
                }
                max_symbol -= 1;
                br.fill_bit_window();
                let p = tables[(br.prefetch_bits() & LENGTHS_TABLE_MASK) as usize];
                br.set_bit_pos(br.bit_pos + p.bits as i32);
                let code_len = p.value as i32;
                if code_len < CODE_LENGTH_LITERALS {
                    code_lengths[symbol as usize] = code_len;
                    symbol += 1;
                    if code_len != 0 {
                        prev_code_len = code_len;
                    }
                } else {
                    let use_prev = code_len == CODE_LENGTH_REPEAT_CODE;
                    let slot = (code_len - CODE_LENGTH_LITERALS) as usize;
                    let extra_bits = CODE_LENGTH_EXTRA_BITS[slot];
                    let repeat_offset = CODE_LENGTH_REPEAT_OFFSETS[slot];
                    let mut repeat = br.read_bits(extra_bits) as i32 + repeat_offset;
                    if symbol + repeat > num_symbols {
                        break 'end;
                    }
                    let length = if use_prev { prev_code_len } else { 0 };
                    while repeat > 0 {
                        code_lengths[symbol as usize] = length;
                        symbol += 1;
                        repeat -= 1;
                    }
                }
            }
            ok = true;
        }
        if !ok {
            return self.set_error(Status::BitstreamError);
        }
        ok
    }

    /// `ReadHuffmanCode`; returns the table size and its offset in `tables`.
    fn read_huffman_code(&mut self, alphabet_size: i32, code_lengths: &mut [i32], tables: Option<&mut Vec<HuffmanCode>>) -> (i32, usize) {
        let simple_code = self.br.read_bits(1);
        for c in code_lengths[..alphabet_size as usize].iter_mut() {
            *c = 0;
        }
        let mut ok;
        if simple_code != 0 {
            let num_symbols = self.br.read_bits(1) + 1;
            let first_symbol_len_code = self.br.read_bits(1);
            let symbol = self.br.read_bits(if first_symbol_len_code == 0 { 1 } else { 8 });
            code_lengths[symbol as usize] = 1;
            if num_symbols == 2 {
                let symbol = self.br.read_bits(8);
                code_lengths[symbol as usize] = 1;
            }
            ok = true;
        } else {
            let mut code_length_code_lengths = [0i32; NUM_CODE_LENGTH_CODES];
            let num_codes = self.br.read_bits(4) as usize + 4;
            for &order in CODE_LENGTH_CODE_ORDER.iter().take(num_codes) {
                code_length_code_lengths[order] = self.br.read_bits(3) as i32;
            }
            ok = self.read_huffman_code_lengths(&code_length_code_lengths, alphabet_size, code_lengths);
        }
        ok = ok && !self.br.eos;
        let mut size = 0;
        let mut base = 0;
        if ok {
            let r = vp8l_build_huffman_table(tables, HUFFMAN_TABLE_BITS, &code_lengths[..alphabet_size as usize]);
            size = r.0;
            base = r.1;
        }
        if !ok || size == 0 {
            self.set_error(Status::BitstreamError);
            return (0, 0);
        }
        (size, base)
    }

    fn read_huffman_codes(&mut self, hdr: &mut Metadata, xsize: i32, ysize: i32, color_cache_bits: u32, allow_recursion: bool) -> bool {
        let mut num_htree_groups = 1usize;
        let mut num_htree_groups_max = 1usize;
        let mut mapping: Option<Vec<i32>> = None;
        let mut huffman_image: Vec<u32> = Vec::new();

        if allow_recursion && self.br.read_bits(1) != 0 {
            let huffman_precision = MIN_HUFFMAN_BITS + self.br.read_bits(NUM_HUFFMAN_BITS);
            let huffman_xsize = sub_sample_size(xsize as u32, huffman_precision) as i32;
            let huffman_ysize = sub_sample_size(ysize as u32, huffman_precision) as i32;
            let huffman_pixs = (huffman_xsize * huffman_ysize) as usize;
            match self.decode_image_stream(huffman_xsize, huffman_ysize, false) {
                Some(img) => huffman_image = img,
                None => return false,
            }
            hdr.huffman_subsample_bits = huffman_precision;
            for px in huffman_image.iter_mut().take(huffman_pixs) {
                let group = ((*px >> 8) & 0xffff) as usize;
                *px = group as u32;
                if group >= num_htree_groups_max {
                    num_htree_groups_max = group + 1;
                }
            }
            if num_htree_groups_max > 1000 || num_htree_groups_max as i64 > xsize as i64 * ysize as i64 {
                let mut map = vec![-1i32; num_htree_groups_max];
                num_htree_groups = 0;
                for px in huffman_image.iter_mut().take(huffman_pixs) {
                    let mg = &mut map[*px as usize];
                    if *mg == -1 {
                        *mg = num_htree_groups as i32;
                        num_htree_groups += 1;
                    }
                    *px = *mg as u32;
                }
                mapping = Some(map);
            } else {
                num_htree_groups = num_htree_groups_max;
            }
        }

        if self.br.eos {
            return false;
        }
        let groups = match self.read_huffman_codes_helper(color_cache_bits, num_htree_groups, num_htree_groups_max, mapping.as_deref(), &mut hdr.tables) {
            Some(g) => g,
            None => return false,
        };
        hdr.huffman_image = huffman_image;
        hdr.num_htree_groups = num_htree_groups;
        hdr.htree_groups = groups;
        true
    }

    fn read_huffman_codes_helper(
        &mut self,
        color_cache_bits: u32,
        num_htree_groups: usize,
        num_htree_groups_max: usize,
        mapping: Option<&[i32]>,
        tables: &mut Vec<HuffmanCode>,
    ) -> Option<Vec<HTreeGroup>> {
        let max_alphabet_size = ALPHABET_SIZE[0] + if color_cache_bits > 0 { 1 << color_cache_bits } else { 0 };
        if (mapping.is_none() && num_htree_groups != num_htree_groups_max) || num_htree_groups > num_htree_groups_max {
            return None;
        }
        let mut code_lengths = vec![0i32; max_alphabet_size as usize];
        let empty = HTreeGroup {
            htrees: [0; 5],
            is_trivial_literal: false,
            literal_arb: 0,
            is_trivial_code: false,
            use_packed_table: false,
            packed_table: Vec::new(),
        };
        let mut groups = vec![empty; num_htree_groups];
        tables.clear();
        for i in 0..num_htree_groups_max {
            if let Some(map) = mapping {
                if map[i] == -1 {
                    for j in 0..HUFFMAN_CODES_PER_META_CODE {
                        let mut alphabet_size = ALPHABET_SIZE[j];
                        if j == 0 && color_cache_bits > 0 {
                            alphabet_size += 1 << color_cache_bits;
                        }
                        if self.read_huffman_code(alphabet_size, &mut code_lengths, None).0 == 0 {
                            return None;
                        }
                    }
                    continue;
                }
            }
            let gi = match mapping {
                None => i,
                Some(map) => map[i] as usize,
            };
            let mut total_size = 0i32;
            let mut is_trivial_literal = true;
            let mut max_bits = 0i32;
            let mut htrees = [0usize; 5];
            for j in 0..HUFFMAN_CODES_PER_META_CODE {
                let mut alphabet_size = ALPHABET_SIZE[j];
                if j == 0 && color_cache_bits > 0 {
                    alphabet_size += 1 << color_cache_bits;
                }
                let (size, base) = self.read_huffman_code(alphabet_size, &mut code_lengths, Some(tables));
                if size == 0 {
                    return None;
                }
                htrees[j] = base;
                let first_bits = tables[base].bits as i32;
                if is_trivial_literal && LITERAL_MAP[j] == 1 {
                    is_trivial_literal = first_bits == 0;
                }
                total_size += first_bits;
                if j <= ALPHA {
                    let mut local_max_bits = code_lengths[0];
                    for &c in code_lengths[1..alphabet_size as usize].iter() {
                        if c > local_max_bits {
                            local_max_bits = c;
                        }
                    }
                    max_bits += local_max_bits;
                }
            }
            let g = &mut groups[gi];
            g.htrees = htrees;
            g.is_trivial_literal = is_trivial_literal;
            g.is_trivial_code = false;
            if is_trivial_literal {
                let red = tables[htrees[RED]].value as u32;
                let blue = tables[htrees[BLUE]].value as u32;
                let alpha = tables[htrees[ALPHA]].value as u32;
                g.literal_arb = (alpha << 24) | (red << 16) | blue;
                if total_size == 0 && (tables[htrees[GREEN]].value as i32) < NUM_LITERAL_CODES {
                    g.is_trivial_code = true;
                    g.literal_arb |= (tables[htrees[GREEN]].value as u32) << 8;
                }
            }
            g.use_packed_table = !g.is_trivial_code && max_bits < HUFFMAN_PACKED_BITS;
            if g.use_packed_table {
                build_packed_table(g, tables);
            }
        }
        Some(groups)
    }

    fn read_transform(&mut self, xsize: &mut i32, ysize: i32) -> bool {
        let ty = match self.br.read_bits(2) {
            0 => TransformType::Predictor,
            1 => TransformType::CrossColor,
            2 => TransformType::SubtractGreen,
            _ => TransformType::ColorIndexing,
        };
        if self.transforms_seen & (1u32 << ty as u32) != 0 {
            return false;
        }
        self.transforms_seen |= 1u32 << ty as u32;
        let mut t = Transform { ty, bits: 0, xsize: *xsize, ysize, data: Vec::new() };
        let mut ok = true;
        match ty {
            TransformType::Predictor | TransformType::CrossColor => {
                t.bits = MIN_TRANSFORM_BITS + self.br.read_bits(NUM_TRANSFORM_BITS);
                let sx = sub_sample_size(t.xsize as u32, t.bits) as i32;
                let sy = sub_sample_size(t.ysize as u32, t.bits) as i32;
                // The transform is registered before its data is decoded.
                self.transforms.push(t);
                let r = self.decode_image_stream(sx, sy, false);
                let last = self.transforms.len() - 1;
                match r {
                    Some(d) => self.transforms[last].data = d,
                    None => ok = false,
                }
                return ok;
            }
            TransformType::ColorIndexing => {
                let num_colors = self.br.read_bits(8) as i32 + 1;
                let bits = if num_colors > 16 {
                    0
                } else if num_colors > 4 {
                    1
                } else if num_colors > 2 {
                    2
                } else {
                    3
                };
                *xsize = sub_sample_size(t.xsize as u32, bits) as i32;
                t.bits = bits;
                self.transforms.push(t);
                let r = self.decode_image_stream(num_colors, 1, false);
                let last = self.transforms.len() - 1;
                match r {
                    Some(d) => {
                        // ExpandColorMap
                        let final_num_colors = 1usize << (8 >> bits);
                        let mut new_map = vec![0u32; final_num_colors];
                        let data: Vec<u8> = d.iter().flat_map(|v| v.to_le_bytes()).collect();
                        let mut new_data = vec![0u8; 4 * final_num_colors];
                        new_data[..4].copy_from_slice(&data[..4]);
                        for i in 4..4 * num_colors as usize {
                            new_data[i] = data[i].wrapping_add(new_data[i - 4]);
                        }
                        for (k, m) in new_map.iter_mut().enumerate() {
                            *m = u32::from_le_bytes([new_data[4 * k], new_data[4 * k + 1], new_data[4 * k + 2], new_data[4 * k + 3]]);
                        }
                        self.transforms[last].data = new_map;
                    }
                    None => ok = false,
                }
                return ok;
            }
            TransformType::SubtractGreen => {}
        }
        self.transforms.push(t);
        ok
    }

    /// `DecodeImageStream`. For level 0 the metadata is stored in `self.hdr` and `Some(empty)`
    /// is returned; otherwise the decoded sub-image.
    fn decode_image_stream(&mut self, xsize: i32, ysize: i32, is_level0: bool) -> Option<Vec<u32>> {
        let mut ok = true;
        let mut transform_xsize = xsize;
        let transform_ysize = ysize;
        let mut color_cache_bits = 0u32;
        let mut hdr = Metadata::default();

        if is_level0 {
            while ok && self.br.read_bits(1) != 0 {
                ok = self.read_transform(&mut transform_xsize, transform_ysize);
            }
        }
        'end: {
            if ok && self.br.read_bits(1) != 0 {
                color_cache_bits = self.br.read_bits(4);
                ok = (1..=MAX_CACHE_BITS).contains(&color_cache_bits);
                if !ok {
                    self.set_error(Status::BitstreamError);
                    break 'end;
                }
            }
            ok = ok && self.read_huffman_codes(&mut hdr, transform_xsize, transform_ysize, color_cache_bits, is_level0);
            if !ok {
                self.set_error(Status::BitstreamError);
                break 'end;
            }
            if color_cache_bits > 0 {
                hdr.color_cache_size = 1 << color_cache_bits;
                hdr.color_cache = vec![0; hdr.color_cache_size];
                hdr.color_cache_shift = 32 - color_cache_bits;
            } else {
                hdr.color_cache_size = 0;
            }
            // UpdateDecoder
            self.width = transform_xsize;
            self.height = transform_ysize;
            hdr.huffman_xsize = sub_sample_size(transform_xsize as u32, hdr.huffman_subsample_bits);
            hdr.huffman_mask = if hdr.huffman_subsample_bits == 0 { !0 } else { (1 << hdr.huffman_subsample_bits) - 1 };

            if is_level0 {
                self.hdr = hdr;
                self.last_pixel = 0;
                return Some(Vec::new());
            }
            let total = transform_xsize as usize * transform_ysize as usize;
            let mut data = vec![0u32; total];
            let saved = std::mem::replace(&mut self.hdr, hdr);
            ok = self.decode_image_data(&mut data, transform_xsize, transform_ysize, transform_ysize, &mut Sink::None, None);
            ok = ok && !self.br.eos;
            self.hdr = saved;
            if ok {
                self.last_pixel = 0;
                return Some(data);
            }
        }
        None
    }

    /// `DecodeImageData` (non-incremental).
    fn decode_image_data(&mut self, data: &mut [u32], width: i32, height: i32, last_row: i32, sink: &mut Sink, mut rows: Option<&mut RowState>) -> bool {
        let mut row = self.last_pixel / width;
        let mut col = self.last_pixel % width;
        let mut src = self.last_pixel as usize;
        let mut last_cached = src;
        let src_end = (width * height) as usize;
        let src_last = (width * last_row) as usize;
        let len_code_limit = NUM_LITERAL_CODES + NUM_LENGTH_CODES;
        let color_cache_limit = len_code_limit + self.hdr.color_cache_size as i32;
        let has_cache = self.hdr.color_cache_size > 0;
        let mask = self.hdr.huffman_mask;
        let mut gi = if src < src_last { self.hdr.group_for_pos(col, row) } else { 0 };

        macro_rules! process {
            ($r:expr) => {
                if let Some(rs) = rows.as_deref_mut() {
                    if $r <= last_row && ($r as usize % NUM_ARGB_CACHE_ROWS == 0) {
                        process_rows(self, rs, data, sink, $r);
                    }
                }
            };
        }

        let mut error = false;
        while src < src_last {
            if (col & mask) == 0 {
                gi = self.hdr.group_for_pos(col, row);
            }
            let code;
            let group = &self.hdr.htree_groups[gi];
            let mut advance = false;
            if group.is_trivial_code {
                data[src] = group.literal_arb;
                advance = true;
                code = 0;
            } else {
                self.br.fill_bit_window();
                if group.use_packed_table {
                    let mut v = 0u32;
                    code = read_packed_symbols(group, &mut self.br, &mut v);
                    if self.br.is_end_of_stream() {
                        break;
                    }
                    if code == PACKED_NON_LITERAL_CODE {
                        data[src] = v;
                        advance = true;
                    }
                } else {
                    code = read_symbol(&self.hdr.tables, group.htrees[GREEN], &mut self.br);
                }
            }
            if !advance {
                if self.br.is_end_of_stream() {
                    break;
                }
                let group = &self.hdr.htree_groups[gi];
                if code < NUM_LITERAL_CODES {
                    if group.is_trivial_literal {
                        data[src] = group.literal_arb | ((code as u32) << 8);
                    } else {
                        let tables = &self.hdr.tables;
                        let red = read_symbol(tables, group.htrees[RED], &mut self.br) as u32;
                        self.br.fill_bit_window();
                        let blue = read_symbol(tables, group.htrees[BLUE], &mut self.br) as u32;
                        let alpha = read_symbol(tables, group.htrees[ALPHA], &mut self.br) as u32;
                        if self.br.is_end_of_stream() {
                            break;
                        }
                        data[src] = (alpha << 24) | (red << 16) | ((code as u32) << 8) | blue;
                    }
                    advance = true;
                } else if code < len_code_limit {
                    let length_sym = code - NUM_LITERAL_CODES;
                    let length = get_copy_distance(length_sym, &mut self.br);
                    let dist_symbol = read_symbol(&self.hdr.tables, group.htrees[DIST], &mut self.br);
                    self.br.fill_bit_window();
                    let dist_code = get_copy_distance(dist_symbol, &mut self.br);
                    let dist = plane_code_to_distance(width, dist_code);
                    if self.br.is_end_of_stream() {
                        break;
                    }
                    if src < dist as usize || src_end - src < length as usize {
                        error = true;
                        break;
                    }
                    let d = dist as usize;
                    for i in 0..length as usize {
                        data[src + i] = data[src + i - d];
                    }
                    src += length as usize;
                    col += length;
                    while col >= width {
                        col -= width;
                        row += 1;
                        process!(row);
                    }
                    if (col & mask) != 0 {
                        gi = self.hdr.group_for_pos(col, row);
                    }
                    if has_cache {
                        while last_cached < src {
                            let v = data[last_cached];
                            self.hdr.cache_insert(v);
                            last_cached += 1;
                        }
                    }
                } else if code < color_cache_limit {
                    let key = (code - len_code_limit) as usize;
                    while last_cached < src {
                        let v = data[last_cached];
                        self.hdr.cache_insert(v);
                        last_cached += 1;
                    }
                    data[src] = self.hdr.color_cache[key];
                    advance = true;
                } else {
                    error = true;
                    break;
                }
            }
            if advance {
                src += 1;
                col += 1;
                if col >= width {
                    col = 0;
                    row += 1;
                    process!(row);
                    if has_cache {
                        while last_cached < src {
                            let v = data[last_cached];
                            self.hdr.cache_insert(v);
                            last_cached += 1;
                        }
                    }
                }
            }
        }
        if error {
            return self.set_error(Status::BitstreamError);
        }
        self.br.eos = self.br.is_end_of_stream();
        if !self.br.eos {
            if let Some(rs) = rows.as_deref_mut() {
                let r = if row > last_row { last_row } else { row };
                process_rows(self, rs, data, sink, r);
            }
            self.status = Status::Ok;
            self.last_pixel = src as i32;
        } else {
            return self.set_error(Status::BitstreamError);
        }
        true
    }

    /// `DecodeAlphaData` (8-bit paletted alpha).
    fn decode_alpha_data(&mut self, data: &mut [u8], width: i32, height: i32, last_row: i32, out: &mut [u8], filter: u8, rs: &mut RowState) -> bool {
        let mut row = self.last_pixel / width;
        let mut col = self.last_pixel % width;
        let mut pos = self.last_pixel;
        let end = width * height;
        let last = width * last_row;
        let len_code_limit = NUM_LITERAL_CODES + NUM_LENGTH_CODES;
        let mask = self.hdr.huffman_mask;
        let mut gi = if pos < last { self.hdr.group_for_pos(col, row) } else { 0 };
        let mut ok = true;
        'end: {
            while !self.br.eos && pos < last {
                if (col & mask) == 0 {
                    gi = self.hdr.group_for_pos(col, row);
                }
                self.br.fill_bit_window();
                let group = &self.hdr.htree_groups[gi];
                let code = read_symbol(&self.hdr.tables, group.htrees[GREEN], &mut self.br);
                if code < NUM_LITERAL_CODES {
                    data[pos as usize] = code as u8;
                    pos += 1;
                    col += 1;
                    if col >= width {
                        col = 0;
                        row += 1;
                        if row <= last_row && (row as usize % NUM_ARGB_CACHE_ROWS == 0) {
                            self.extract_paletted_alpha_rows(rs, data, out, filter, row);
                        }
                    }
                } else if code < len_code_limit {
                    let length_sym = code - NUM_LITERAL_CODES;
                    let length = get_copy_distance(length_sym, &mut self.br);
                    let dist_symbol = read_symbol(&self.hdr.tables, group.htrees[DIST], &mut self.br);
                    self.br.fill_bit_window();
                    let dist_code = get_copy_distance(dist_symbol, &mut self.br);
                    let dist = plane_code_to_distance(width, dist_code);
                    if pos >= dist && end - pos >= length {
                        let (p, d) = (pos as usize, dist as usize);
                        for i in 0..length as usize {
                            data[p + i] = data[p + i - d];
                        }
                    } else {
                        ok = false;
                        break 'end;
                    }
                    pos += length;
                    col += length;
                    while col >= width {
                        col -= width;
                        row += 1;
                        if row <= last_row && (row as usize % NUM_ARGB_CACHE_ROWS == 0) {
                            self.extract_paletted_alpha_rows(rs, data, out, filter, row);
                        }
                    }
                    if pos < last && (col & mask) != 0 {
                        gi = self.hdr.group_for_pos(col, row);
                    }
                } else {
                    ok = false;
                    break 'end;
                }
                self.br.eos = self.br.is_end_of_stream();
            }
            let r = if row > last_row { last_row } else { row };
            self.extract_paletted_alpha_rows(rs, data, out, filter, r);
        }
        self.br.eos = self.br.is_end_of_stream();
        if !ok || (self.br.eos && pos < end) {
            let s = if self.br.eos { Status::Suspended } else { Status::BitstreamError };
            return self.set_error(s);
        }
        self.last_pixel = pos;
        ok
    }

    fn extract_paletted_alpha_rows(&mut self, rs: &mut RowState, data: &[u8], out: &mut [u8], filter: u8, last_row: i32) {
        // crop_top is 0: all rows are processed.
        let first_row = rs.last_row;
        if last_row > first_row {
            let width = rs.final_width;
            let t = &self.transforms[0];
            let in_off = self.width as usize * first_row as usize;
            let out_off = width * first_row as usize;
            color_index_inverse_alpha(t, first_row, last_row, &data[in_off..], &mut out[out_off..]);
            alpha_apply_filter(rs, filter, first_row, last_row, out, out_off, width);
        }
        rs.last_row = last_row;
        rs.last_out_row = last_row;
    }
}

/// `AlphaApplyFilter` (in place on `out`).
fn alpha_apply_filter(rs: &mut RowState, filter: u8, first_row: i32, last_row: i32, out: &mut [u8], out_off: usize, stride: usize) {
    if filter != 0 {
        let mut prev = rs.prev_line;
        let mut o = out_off;
        for _ in first_row..last_row {
            super::alpha::unfilter_in_place(filter, out, prev, o, stride);
            prev = Some(o);
            o += stride;
        }
        rs.prev_line = prev;
    }
}

/// `ProcessRows` / `ExtractAlphaRows`.
fn process_rows(dec: &Decoder, rs: &mut RowState, data: &[u32], sink: &mut Sink, row: i32) {
    match sink {
        Sink::None => {}
        Sink::Rgba { out, stride } => {
            let num_rows = row - rs.last_row;
            if num_rows > 0 {
                let rows_off = dec.width as usize * rs.last_row as usize;
                apply_inverse_transforms(dec, rs, rs.last_row, num_rows, &data[rows_off..]);
                let w = rs.final_width;
                for k in 0..num_rows as usize {
                    let o = (rs.last_out_row as usize + k) * *stride;
                    let src = &rs.argb_cache[w + k * w..w + (k + 1) * w];
                    for (x, &argb) in src.iter().enumerate() {
                        out[o + 4 * x] = (argb >> 16) as u8;
                        out[o + 4 * x + 1] = (argb >> 8) as u8;
                        out[o + 4 * x + 2] = argb as u8;
                        out[o + 4 * x + 3] = (argb >> 24) as u8;
                    }
                }
                rs.last_out_row += num_rows;
            }
            rs.last_row = row;
        }
        Sink::Alpha { out, filter } => {
            let mut cur_row = rs.last_row;
            let mut num_rows = row - cur_row;
            let mut in_off = dec.width as usize * cur_row as usize;
            let width = rs.final_width;
            while num_rows > 0 {
                let n = num_rows.min(NUM_ARGB_CACHE_ROWS as i32);
                apply_inverse_transforms(dec, rs, cur_row, n, &data[in_off..]);
                let dst_off = width * cur_row as usize;
                let cache_pixs = width * n as usize;
                for i in 0..cache_pixs {
                    out[dst_off + i] = (rs.argb_cache[width + i] >> 8) as u8;
                }
                alpha_apply_filter(rs, *filter, cur_row, cur_row + n, out, dst_off, width);
                num_rows -= n;
                in_off += n as usize * dec.width as usize;
                cur_row += n;
            }
            rs.last_row = row;
            rs.last_out_row = row;
        }
    }
}

fn apply_inverse_transforms(dec: &Decoder, rs: &mut RowState, start_row: i32, num_rows: i32, rows: &[u32]) {
    let cache_pixs = rs.final_width * num_rows as usize;
    let end_row = start_row + num_rows;
    let base = rs.final_width;
    let n = dec.transforms.len();
    if n == 0 {
        rs.argb_cache[base..base + cache_pixs].copy_from_slice(&rows[..cache_pixs]);
        return;
    }
    let mut first = true;
    for k in (0..n).rev() {
        let t = &dec.transforms[k];
        if first {
            inverse_transform(t, start_row, end_row, rows, &mut rs.argb_cache, base);
            first = false;
        } else {
            let tmp = rs.argb_cache[base..base + cache_pixs].to_vec();
            inverse_transform(t, start_row, end_row, &tmp, &mut rs.argb_cache, base);
        }
    }
}

/// Header of a VP8L image: `VP8LDecodeHeader`. Returns the decoder ready to decode pixels.
pub fn decode_header(data: &[u8]) -> Result<(Decoder<'_>, i32, i32), Status> {
    let mut dec = Decoder::new(data);
    let (width, height, _) = match read_image_info(&mut dec.br) {
        Some(v) => v,
        None => {
            dec.set_error(Status::BitstreamError);
            return Err(dec.status);
        }
    };
    if dec.decode_image_stream(width, height, true).is_none() {
        return Err(if dec.status == Status::Ok { Status::BitstreamError } else { dec.status });
    }
    Ok((dec, width, height))
}

impl<'a> Decoder<'a> {
    /// `VP8LDecodeImage` into RGBA (`out` has `height` rows of `stride` bytes, image width `io_width`).
    pub fn decode_image(&mut self, io_width: i32, io_height: i32, out: &mut [u8], stride: usize) -> Result<(), Status> {
        let mut rs = RowState {
            last_row: 0,
            last_out_row: 0,
            argb_cache: vec![0; io_width as usize * (NUM_ARGB_CACHE_ROWS + 1)],
            final_width: io_width as usize,
            prev_line: None,
        };
        let mut pixels = vec![0u32; self.width as usize * self.height as usize];
        let (w, h) = (self.width, self.height);
        let mut sink = Sink::Rgba { out, stride };
        if !self.decode_image_data(&mut pixels, w, h, io_height, &mut sink, Some(&mut rs)) {
            return Err(if self.status == Status::Ok { Status::BitstreamError } else { self.status });
        }
        Ok(())
    }
}

/// Lossless alpha decoding (`VP8LDecodeAlphaHeader` + `VP8LDecodeAlphaImageStream` for all
/// rows): fills `out` (`width * height`) with the unfiltered alpha values.
pub fn decode_alpha(data: &[u8], width: i32, height: i32, filter: u8, out: &mut [u8]) -> bool {
    let mut dec = Decoder::new(data);
    dec.width = width;
    dec.height = height;
    if dec.decode_image_stream(width, height, true).is_none() {
        return false;
    }
    let use_8b = dec.transforms.len() == 1 && dec.transforms[0].ty == TransformType::ColorIndexing && is_8b_optimizable(&dec.hdr);
    let mut rs = RowState {
        last_row: 0,
        last_out_row: 0,
        argb_cache: if use_8b { Vec::new() } else { vec![0; width as usize * (NUM_ARGB_CACHE_ROWS + 1)] },
        final_width: width as usize,
        prev_line: None,
    };
    let (w, h) = (dec.width, dec.height);
    if use_8b {
        let mut pixels = vec![0u8; w as usize * h as usize];
        dec.decode_alpha_data(&mut pixels, w, h, height, out, filter, &mut rs)
    } else {
        let mut pixels = vec![0u32; w as usize * h as usize];
        let mut sink = Sink::Alpha { out, filter };
        dec.decode_image_data(&mut pixels, w, h, height, &mut sink, Some(&mut rs))
    }
}

fn is_8b_optimizable(hdr: &Metadata) -> bool {
    if hdr.color_cache_size > 0 {
        return false;
    }
    for g in hdr.htree_groups.iter().take(hdr.num_htree_groups) {
        if hdr.tables[g.htrees[RED]].bits > 0 || hdr.tables[g.htrees[BLUE]].bits > 0 || hdr.tables[g.htrees[ALPHA]].bits > 0 {
            return false;
        }
    }
    true
}
