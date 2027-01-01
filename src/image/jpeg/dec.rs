//! Port of the parts of libjpeg-turbo 3.2.0's decompressor that Pillow 13.0.0 uses
//! (`jpeg_read_header`, `jpeg_start_decompress`, `jpeg_read_scanlines`,
//! `jpeg_finish_decompress` with the default parameters: `JDCT_ISLOW`, fancy upsampling,
//! block smoothing, no scaling, no quantization).
//!
//! Pillow feeds the decoder through a suspending data source (`JpegDecode.c`): it reads the
//! file in blocks of 65536 bytes (`ImageFile.load`, `decodermaxblock`), and libjpeg suspends
//! whenever it needs data beyond the current block. A suspension followed by a retry with more
//! data is equivalent to reading on, so this port models the data source as a window that
//! grows by one block on every suspension; a suspension at the end of the file is final (Pillow
//! then raises "image file is truncated"). Modules that cannot suspend (the arithmetic decoder)
//! raise `JERR_CANT_SUSPEND` at the end of the current window, as they do under Pillow.
//!
//! Warnings and trace messages have no effect (Pillow installs a no-op `output_message`); every
//! `ERREXIT` becomes [`Fail::Broken`] ("broken data stream when reading image file").

mod arith;
mod lossless;
mod output;

pub const CHUNK: usize = 65536;

/// Why decoding stopped early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fail {
    /// The data source ran out of data at the end of the file.
    Suspend,
    /// `ERREXIT` (any libjpeg error).
    Broken,
    /// A feature that this port does not implement.
    Unsupported,
}

type R<T> = Result<T, Fail>;

macro_rules! errexit {
    () => {
        return Err(Fail::Broken)
    };
}

pub const NATURAL_ORDER: [usize; 80] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21,
    28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61,
    54, 47, 55, 62, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63,
];

// Markers.
const M_SOF0: u8 = 0xc0;
const M_SOF1: u8 = 0xc1;
const M_SOF2: u8 = 0xc2;
const M_SOF3: u8 = 0xc3;
const M_SOF5: u8 = 0xc5;
const M_SOF6: u8 = 0xc6;
const M_SOF7: u8 = 0xc7;
const M_JPG: u8 = 0xc8;
const M_SOF9: u8 = 0xc9;
const M_SOF10: u8 = 0xca;
const M_SOF11: u8 = 0xcb;
const M_SOF13: u8 = 0xcd;
const M_SOF14: u8 = 0xce;
const M_SOF15: u8 = 0xcf;
const M_DHT: u8 = 0xc4;
const M_DAC: u8 = 0xcc;
const M_RST0: u8 = 0xd0;
const M_RST7: u8 = 0xd7;
const M_SOI: u8 = 0xd8;
const M_EOI: u8 = 0xd9;
const M_SOS: u8 = 0xda;
const M_DQT: u8 = 0xdb;
const M_DNL: u8 = 0xdc;
const M_DRI: u8 = 0xdd;
const M_APP0: u8 = 0xe0;
const M_APP14: u8 = 0xee;
const M_APP15: u8 = 0xef;
const M_COM: u8 = 0xfe;
const M_TEM: u8 = 0x01;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ColorSpace {
    Unknown,
    Grayscale,
    Rgb,
    YCbCr,
    Cmyk,
    Ycck,
}

/// What Pillow asks the decoder for (`rawmode` in `JpegDecode.c`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OutMode {
    /// `L` -> `JCS_GRAYSCALE`
    L,
    /// `RGBX` (from `RGB` with `JCS_EXTENSIONS`) -> `JCS_EXT_RGBX`
    Rgbx,
    /// `CMYK;I` -> `JCS_CMYK`
    CmykInverted,
}

#[derive(Clone)]
pub struct HuffTbl {
    pub bits: [u8; 17],
    pub huffval: [u8; 256],
}

struct Derived {
    maxcode: [i32; 18],
    valoffset: [i32; 18],
    lookup: [i32; 256],
    huffval: [u8; 256],
}

const HUFF_LOOKAHEAD: i32 = 8;
const MIN_GET_BITS: i32 = 57; // BIT_BUF_SIZE (64 on Win64) - 7

fn make_derived(tbl: Option<&HuffTbl>, is_dc: bool, lossless: bool) -> R<Derived> {
    let htbl = match tbl {
        Some(t) => t,
        None => errexit!(),
    };
    let mut huffsize = [0u8; 257];
    let mut huffcode = [0u32; 257];
    let mut p = 0usize;
    for l in 1..=16usize {
        let i = htbl.bits[l] as usize;
        if p + i > 256 {
            errexit!();
        }
        for _ in 0..i {
            huffsize[p] = l as u8;
            p += 1;
        }
    }
    huffsize[p] = 0;
    let numsymbols = p;
    let mut code: u32 = 0;
    let mut si = huffsize[0] as u32;
    p = 0;
    while huffsize[p] != 0 {
        while huffsize[p] as u32 == si {
            huffcode[p] = code;
            p += 1;
            code += 1;
        }
        if (code as i64) >= (1i64 << si) {
            errexit!();
        }
        code <<= 1;
        si += 1;
    }
    let mut d = Derived { maxcode: [0; 18], valoffset: [0; 18], lookup: [0; 256], huffval: htbl.huffval };
    p = 0;
    for l in 1..=16usize {
        if htbl.bits[l] != 0 {
            d.valoffset[l] = p as i32 - huffcode[p] as i32;
            p += htbl.bits[l] as usize;
            d.maxcode[l] = huffcode[p - 1] as i32;
        } else {
            d.maxcode[l] = -1;
        }
    }
    d.valoffset[17] = 0;
    d.maxcode[17] = 0xFFFFF;
    for e in d.lookup.iter_mut() {
        *e = (HUFF_LOOKAHEAD + 1) << HUFF_LOOKAHEAD;
    }
    p = 0;
    for l in 1..=HUFF_LOOKAHEAD as usize {
        for _ in 1..=htbl.bits[l] as usize {
            let mut lookbits = (huffcode[p] as usize) << (HUFF_LOOKAHEAD as usize - l);
            for _ in 0..(1usize << (HUFF_LOOKAHEAD as usize - l)) {
                d.lookup[lookbits] = ((l as i32) << HUFF_LOOKAHEAD) | htbl.huffval[p] as i32;
                lookbits += 1;
            }
            p += 1;
        }
    }
    if is_dc {
        let max = if lossless { 16 } else { 15 };
        for i in 0..numsymbols {
            if htbl.huffval[i] > max {
                errexit!();
            }
        }
    }
    Ok(d)
}

pub const STD_BITS_DC_LUM: [u8; 17] = [0, 0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
pub const STD_VAL_DC: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
pub const STD_BITS_DC_CHR: [u8; 17] = [0, 0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0];
pub const STD_BITS_AC_LUM: [u8; 17] = [0, 0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d];
pub const STD_VAL_AC_LUM: [u8; 162] = [
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07, 0x22, 0x71,
    0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0, 0x24, 0x33, 0x62, 0x72,
    0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x34, 0x35, 0x36, 0x37,
    0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
    0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83,
    0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3,
    0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3,
    0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
    0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
];
pub const STD_BITS_AC_CHR: [u8; 17] = [0, 0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77];
pub const STD_VAL_AC_CHR: [u8; 162] = [
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71, 0x13, 0x22,
    0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0, 0x15, 0x62, 0x72, 0xd1,
    0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x35, 0x36,
    0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
    0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a,
    0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a,
    0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba,
    0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda,
    0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
];

pub fn std_table(bits: &[u8; 17], vals: &[u8]) -> HuffTbl {
    let mut t = HuffTbl { bits: *bits, huffval: [0; 256] };
    t.huffval[..vals.len()].copy_from_slice(vals);
    t
}

#[derive(Clone, Default)]
struct Comp {
    id: i32,
    index: usize,
    h: usize,
    v: usize,
    tq: usize,
    dc_tbl: usize,
    ac_tbl: usize,
    wib: usize,
    hib: usize,
    dw: usize,
    dh: usize,
    qt: Option<[u16; 64]>,
    mcu_w: usize,
    mcu_h: usize,
    mcu_blocks: usize,
    last_col_w: usize,
    last_row_h: usize,
    /// Width of the coefficient array in blocks (`jround_up(wib, h)`).
    bw: usize,
    /// Height of the coefficient array in blocks.
    bh: usize,
}

/// The data source with Pillow's block-wise feeding.
struct Src<'a> {
    data: &'a [u8],
    /// The restart point (`next_input_byte`); may exceed `data.len()` after a skip.
    pos: usize,
    /// End of the data that Pillow has passed so far.
    avail: usize,
    /// Set while a module that cannot suspend reads.
    no_suspend: bool,
}

impl<'a> Src<'a> {
    /// `fill_input_buffer` failed: suspend, which Pillow answers with the next block.
    fn more(&mut self) -> R<()> {
        if self.no_suspend {
            errexit!(); // JERR_CANT_SUSPEND
        }
        if self.avail >= self.data.len() {
            return Err(Fail::Suspend);
        }
        self.avail = (self.avail + CHUNK).min(self.data.len());
        Ok(())
    }
}

/// Bit reader working state (`bitread_working_state`).
#[derive(Clone, Copy)]
struct BR {
    pos: usize,
    get_buffer: u64,
    bits_left: i32,
}

#[derive(Clone, Default)]
struct Entropy {
    get_buffer: u64,
    bits_left: i32,
    insufficient: bool,
    last_dc: [i32; 4],
    eobrun: u32,
    restarts_to_go: u32,
    dc_derived: [Option<std::rc::Rc<DerivedBox>>; 4],
    ac_derived: [Option<std::rc::Rc<DerivedBox>>; 4],
    // arithmetic decoding
    c: i64,
    a: i64,
    ct: i32,
    dc_context: [i32; 4],
    fixed_bin: [u8; 4],
}

struct DerivedBox(Derived);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanKind {
    Huff,
    DcFirst,
    AcFirst,
    DcRefine,
    AcRefine,
    Arith,
    ArithDcFirst,
    ArithAcFirst,
    ArithDcRefine,
    ArithAcRefine,
    Lossless,
}

pub struct Decoder<'a> {
    src: Src<'a>,
    unread_marker: u8,
    saw_soi: bool,
    saw_sof: bool,
    discarded_bytes: u32,
    next_restart_num: u32,
    restart_interval: u32,
    pub saw_jfif: bool,
    pub saw_adobe: bool,
    pub adobe_transform: u8,
    progressive: bool,
    arith: bool,
    lossless: bool,
    data_precision: i32,
    pub image_width: usize,
    pub image_height: usize,
    num_components: usize,
    comps: Vec<Comp>,
    qtables: [Option<[u16; 64]>; 4],
    dc_huff: [Option<HuffTbl>; 4],
    ac_huff: [Option<HuffTbl>; 4],
    arith_dc_l: [u8; 16],
    arith_dc_u: [u8; 16],
    arith_ac_k: [u8; 16],
    comps_in_scan: usize,
    cur_comp: [usize; 4],
    ss: i32,
    se: i32,
    ah: i32,
    al: i32,
    input_scan_number: i32,
    inheaders: bool,
    has_multiple_scans: bool,
    eoi_reached: bool,
    max_h: usize,
    max_v: usize,
    total_imcu_rows: usize,
    mcus_per_row: usize,
    blocks_in_mcu: usize,
    mcu_membership: [usize; 10],
    coef_bits: Vec<[i32; 64]>,
    entropy: Entropy,
    kind: ScanKind,
    coefs: Vec<Vec<[i16; 64]>>,
    last_good_imcu_row: usize,
    pub jpeg_color_space: ColorSpace,
    arith_dc_stats: Vec<[u8; 64]>,
    arith_ac_stats: Vec<[u8; 256]>,
    ll: lossless::State,
}

impl<'a> Decoder<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Decoder {
            src: Src { data, pos: 0, avail: data.len().min(CHUNK), no_suspend: false },
            unread_marker: 0,
            saw_soi: false,
            saw_sof: false,
            discarded_bytes: 0,
            next_restart_num: 0,
            restart_interval: 0,
            saw_jfif: false,
            saw_adobe: false,
            adobe_transform: 0,
            progressive: false,
            arith: false,
            lossless: false,
            data_precision: 8,
            image_width: 0,
            image_height: 0,
            num_components: 0,
            comps: Vec::new(),
            qtables: [None; 4],
            dc_huff: [None, None, None, None],
            ac_huff: [None, None, None, None],
            arith_dc_l: [0; 16],
            arith_dc_u: [1; 16],
            arith_ac_k: [5; 16],
            comps_in_scan: 0,
            cur_comp: [0; 4],
            ss: 0,
            se: 0,
            ah: 0,
            al: 0,
            input_scan_number: 0,
            inheaders: true,
            has_multiple_scans: false,
            eoi_reached: false,
            max_h: 1,
            max_v: 1,
            total_imcu_rows: 0,
            mcus_per_row: 0,
            blocks_in_mcu: 0,
            mcu_membership: [0; 10],
            coef_bits: Vec::new(),
            entropy: Entropy::default(),
            kind: ScanKind::Huff,
            coefs: Vec::new(),
            last_good_imcu_row: 0,
            jpeg_color_space: ColorSpace::Unknown,
            arith_dc_stats: vec![[0u8; 64]; 16],
            arith_ac_stats: vec![[0u8; 256]; 16],
            ll: lossless::State::default(),
        }
    }

    /// The restart point of the data source (bytes Pillow considers processed).
    pub fn consumed(&self) -> usize {
        self.src.pos.min(self.src.data.len())
    }

    // ------------------------------------------------------------------
    // Byte input (jdmarker.c macros)

    fn input_byte(&mut self, c: &mut usize) -> R<u8> {
        while *c >= self.src.avail {
            self.src.more()?;
        }
        let b = self.src.data[*c];
        *c += 1;
        Ok(b)
    }

    fn input_2bytes(&mut self, c: &mut usize) -> R<u32> {
        let hi = self.input_byte(c)? as u32;
        let lo = self.input_byte(c)? as u32;
        Ok((hi << 8) + lo)
    }

    fn skip_input_data(&mut self, n: i64) {
        if n > 0 {
            self.src.pos += n as usize;
        }
    }

    // ------------------------------------------------------------------
    // Marker reading (jdmarker.c)

    fn get_soi(&mut self) -> R<()> {
        if self.saw_soi {
            errexit!();
        }
        for i in 0..16 {
            self.arith_dc_l[i] = 0;
            self.arith_dc_u[i] = 1;
            self.arith_ac_k[i] = 5;
        }
        self.restart_interval = 0;
        self.jpeg_color_space = ColorSpace::Unknown;
        self.saw_jfif = false;
        self.saw_adobe = false;
        self.adobe_transform = 0;
        self.saw_soi = true;
        Ok(())
    }

    fn get_sof(&mut self, is_prog: bool, is_lossless: bool, is_arith: bool) -> R<()> {
        let mut c = self.src.pos;
        if self.saw_sof {
            errexit!();
        }
        self.progressive = is_prog;
        self.lossless = is_lossless;
        self.arith = is_arith;
        let length = self.input_2bytes(&mut c)? as i64;
        self.data_precision = self.input_byte(&mut c)? as i32;
        let h = self.input_2bytes(&mut c)? as usize;
        let w = self.input_2bytes(&mut c)? as usize;
        let nc = self.input_byte(&mut c)? as usize;
        self.image_height = h;
        self.image_width = w;
        self.num_components = nc;
        let length = length - 8;
        if h == 0 || w == 0 || nc == 0 {
            errexit!();
        }
        if length != (nc * 3) as i64 {
            errexit!();
        }
        if self.comps.is_empty() {
            self.comps = vec![Comp::default(); nc];
        }
        for ci in 0..nc {
            self.comps[ci].index = ci;
            self.comps[ci].id = self.input_byte(&mut c)? as i32;
            let s = self.input_byte(&mut c)? as usize;
            self.comps[ci].h = (s >> 4) & 15;
            self.comps[ci].v = s & 15;
            self.comps[ci].tq = self.input_byte(&mut c)? as usize;
        }
        self.saw_sof = true;
        self.src.pos = c;
        Ok(())
    }

    fn get_sos(&mut self) -> R<()> {
        let mut c = self.src.pos;
        if !self.saw_sof {
            errexit!();
        }
        let length = self.input_2bytes(&mut c)? as usize;
        let n = self.input_byte(&mut c)? as usize;
        if length != n * 2 + 6 || n < 1 || n > 4 {
            errexit!();
        }
        self.comps_in_scan = n;
        let mut found = [false; 4]; // cur_comp_info[ci] != NULL, indexed by position ci
        let mut chosen: [usize; 4] = [usize::MAX; 4];
        for i in 0..n {
            let cc = self.input_byte(&mut c)? as i32;
            let t = self.input_byte(&mut c)? as usize;
            let mut idx = None;
            for ci in 0..self.num_components.min(4) {
                // `!cinfo->cur_comp_info[ci]` checks the slot with the component's index
                if cc == self.comps[ci].id && !found[ci] {
                    idx = Some(ci);
                    break;
                }
            }
            let ci = match idx {
                Some(ci) => ci,
                None => errexit!(),
            };
            // cur_comp_info[i] = compptr
            if i < 4 {
                found[i] = true;
            }
            chosen[i] = ci;
            self.comps[ci].dc_tbl = (t >> 4) & 15;
            self.comps[ci].ac_tbl = t & 15;
            for pi in 0..i {
                if chosen[pi] == ci {
                    errexit!();
                }
            }
        }
        for i in 0..n {
            self.cur_comp[i] = chosen[i];
        }
        self.ss = self.input_byte(&mut c)? as i32;
        self.se = self.input_byte(&mut c)? as i32;
        let t = self.input_byte(&mut c)? as i32;
        self.ah = (t >> 4) & 15;
        self.al = t & 15;
        self.next_restart_num = 0;
        self.input_scan_number += 1;
        self.src.pos = c;
        Ok(())
    }

    fn get_dac(&mut self) -> R<()> {
        let mut c = self.src.pos;
        let mut length = self.input_2bytes(&mut c)? as i64 - 2;
        while length > 0 {
            let index = self.input_byte(&mut c)? as usize;
            let val = self.input_byte(&mut c)?;
            length -= 2;
            if index >= 32 {
                errexit!();
            }
            if index >= 16 {
                self.arith_ac_k[index - 16] = val;
            } else {
                self.arith_dc_l[index] = val & 0x0f;
                self.arith_dc_u[index] = val >> 4;
                if self.arith_dc_l[index] > self.arith_dc_u[index] {
                    errexit!();
                }
            }
        }
        if length != 0 {
            errexit!();
        }
        self.src.pos = c;
        Ok(())
    }

    fn get_dht(&mut self) -> R<()> {
        let mut c = self.src.pos;
        let mut length = self.input_2bytes(&mut c)? as i64 - 2;
        while length > 16 {
            let mut index = self.input_byte(&mut c)? as i32;
            let mut bits = [0u8; 17];
            let mut count = 0usize;
            for i in 1..=16 {
                bits[i] = self.input_byte(&mut c)?;
                count += bits[i] as usize;
            }
            length -= 17;
            if count > 256 || count as i64 > length {
                errexit!();
            }
            let mut huffval = [0u8; 256];
            for i in 0..count {
                huffval[i] = self.input_byte(&mut c)?;
            }
            length -= count as i64;
            let t = HuffTbl { bits, huffval };
            if index & 0x10 != 0 {
                index -= 0x10;
                if !(0..4).contains(&index) {
                    errexit!();
                }
                self.ac_huff[index as usize] = Some(t);
            } else {
                if !(0..4).contains(&index) {
                    errexit!();
                }
                self.dc_huff[index as usize] = Some(t);
            }
        }
        if length != 0 {
            errexit!();
        }
        self.src.pos = c;
        Ok(())
    }

    fn get_dqt(&mut self) -> R<()> {
        let mut c = self.src.pos;
        let mut length = self.input_2bytes(&mut c)? as i64 - 2;
        while length > 0 {
            let n = self.input_byte(&mut c)? as usize;
            let prec = n >> 4;
            let n = n & 0x0f;
            if n >= 4 {
                errexit!();
            }
            let mut q = self.qtables[n].unwrap_or([0u16; 64]);
            for i in 0..64 {
                let tmp = if prec != 0 { self.input_2bytes(&mut c)? } else { self.input_byte(&mut c)? as u32 };
                q[NATURAL_ORDER[i]] = tmp as u16;
            }
            self.qtables[n] = Some(q);
            length -= 65;
            if prec != 0 {
                length -= 64;
            }
        }
        if length != 0 {
            errexit!();
        }
        self.src.pos = c;
        Ok(())
    }

    fn get_dri(&mut self) -> R<()> {
        let mut c = self.src.pos;
        let length = self.input_2bytes(&mut c)?;
        if length != 4 {
            errexit!();
        }
        let tmp = self.input_2bytes(&mut c)?;
        self.restart_interval = tmp;
        self.src.pos = c;
        Ok(())
    }

    fn examine_app0(&mut self, data: &[u8], datalen: usize) {
        if datalen >= 14 && data[0] == 0x4a && data[1] == 0x46 && data[2] == 0x49 && data[3] == 0x46 && data[4] == 0 {
            self.saw_jfif = true;
        }
    }

    fn examine_app14(&mut self, data: &[u8], datalen: usize) {
        if datalen >= 12 && data[0] == 0x41 && data[1] == 0x64 && data[2] == 0x6f && data[3] == 0x62 && data[4] == 0x65 {
            self.saw_adobe = true;
            self.adobe_transform = data[11];
        }
    }

    fn get_interesting_appn(&mut self) -> R<()> {
        let mut c = self.src.pos;
        let mut length = self.input_2bytes(&mut c)? as i64 - 2;
        let numtoread = if length >= 14 { 14 } else if length > 0 { length as usize } else { 0 };
        let mut b = [0u8; 14];
        for i in 0..numtoread {
            b[i] = self.input_byte(&mut c)?;
        }
        length -= numtoread as i64;
        match self.unread_marker {
            M_APP0 => self.examine_app0(&b, numtoread),
            M_APP14 => self.examine_app14(&b, numtoread),
            _ => errexit!(),
        }
        self.src.pos = c;
        if length > 0 {
            self.skip_input_data(length);
        }
        Ok(())
    }

    fn skip_variable(&mut self) -> R<()> {
        let mut c = self.src.pos;
        let length = self.input_2bytes(&mut c)? as i64 - 2;
        self.src.pos = c;
        if length > 0 {
            self.skip_input_data(length);
        }
        Ok(())
    }

    fn next_marker(&mut self) -> R<()> {
        let mut c = self.src.pos;
        loop {
            let mut b = self.input_byte(&mut c)?;
            while b != 0xff {
                self.discarded_bytes += 1;
                self.src.pos = c;
                b = self.input_byte(&mut c)?;
            }
            loop {
                b = self.input_byte(&mut c)?;
                if b != 0xff {
                    break;
                }
            }
            if b != 0 {
                self.discarded_bytes = 0;
                self.unread_marker = b;
                self.src.pos = c;
                return Ok(());
            }
            self.discarded_bytes += 2;
            self.src.pos = c;
        }
    }

    fn first_marker(&mut self) -> R<()> {
        let mut c = self.src.pos;
        let b1 = self.input_byte(&mut c)?;
        let b2 = self.input_byte(&mut c)?;
        if b1 != 0xff || b2 != M_SOI {
            errexit!();
        }
        self.unread_marker = b2;
        self.src.pos = c;
        Ok(())
    }

    /// `read_markers`: returns `true` at SOS and `false` at EOI.
    fn read_markers(&mut self) -> R<bool> {
        loop {
            if self.unread_marker == 0 {
                if !self.saw_soi {
                    self.first_marker()?;
                } else {
                    self.next_marker()?;
                }
            }
            match self.unread_marker {
                M_SOI => self.get_soi()?,
                M_SOF0 | M_SOF1 => self.get_sof(false, false, false)?,
                M_SOF2 => self.get_sof(true, false, false)?,
                M_SOF3 => self.get_sof(false, true, false)?,
                M_SOF9 => self.get_sof(false, false, true)?,
                M_SOF10 => self.get_sof(true, false, true)?,
                M_SOF11 => self.get_sof(false, true, true)?,
                M_SOF5 | M_SOF6 | M_SOF7 | M_JPG | M_SOF13 | M_SOF14 | M_SOF15 => errexit!(),
                M_SOS => {
                    self.get_sos()?;
                    self.unread_marker = 0;
                    return Ok(true);
                }
                M_EOI => {
                    self.unread_marker = 0;
                    return Ok(false);
                }
                M_DAC => self.get_dac()?,
                M_DHT => self.get_dht()?,
                M_DQT => self.get_dqt()?,
                M_DRI => self.get_dri()?,
                M_APP0 | M_APP14 => self.get_interesting_appn()?,
                m if (M_APP0..=M_APP15).contains(&m) => self.skip_variable()?,
                M_COM => self.skip_variable()?,
                m if (M_RST0..=M_RST7).contains(&m) || m == M_TEM => {}
                M_DNL => self.skip_variable()?,
                _ => errexit!(),
            }
            self.unread_marker = 0;
        }
    }

    fn read_restart_marker(&mut self) -> R<()> {
        if self.unread_marker == 0 {
            self.next_marker()?;
        }
        if self.unread_marker as u32 == M_RST0 as u32 + self.next_restart_num {
            self.unread_marker = 0;
        } else {
            self.resync_to_restart(self.next_restart_num as i32)?;
        }
        self.next_restart_num = (self.next_restart_num + 1) & 7;
        Ok(())
    }

    fn resync_to_restart(&mut self, desired: i32) -> R<()> {
        let mut marker = self.unread_marker as i32;
        loop {
            let action = if marker < M_SOF0 as i32 {
                2
            } else if marker < M_RST0 as i32 || marker > M_RST7 as i32 {
                3
            } else if marker == M_RST0 as i32 + ((desired + 1) & 7) || marker == M_RST0 as i32 + ((desired + 2) & 7) {
                3
            } else if marker == M_RST0 as i32 + ((desired - 1) & 7) || marker == M_RST0 as i32 + ((desired - 2) & 7) {
                2
            } else {
                1
            };
            match action {
                1 => {
                    self.unread_marker = 0;
                    return Ok(());
                }
                2 => {
                    self.next_marker()?;
                    marker = self.unread_marker as i32;
                }
                _ => return Ok(()),
            }
        }
    }

    // ------------------------------------------------------------------
    // Input control (jdinput.c, jdapimin.c)

    fn initial_setup(&mut self) -> R<()> {
        if self.image_height > 65500 || self.image_width > 65500 {
            errexit!();
        }
        if self.lossless {
            if self.data_precision < 2 || self.data_precision > 16 {
                errexit!();
            }
        } else if self.data_precision != 8 && self.data_precision != 12 {
            errexit!();
        }
        if self.num_components > 10 {
            errexit!();
        }
        let du = if self.lossless { 1 } else { 8 };
        self.max_h = 1;
        self.max_v = 1;
        for c in &self.comps {
            if c.h == 0 || c.h > 4 || c.v == 0 || c.v > 4 {
                errexit!();
            }
            self.max_h = self.max_h.max(c.h);
            self.max_v = self.max_v.max(c.v);
        }
        let (w, h, mh, mv) = (self.image_width, self.image_height, self.max_h, self.max_v);
        for c in self.comps.iter_mut() {
            c.wib = div_round_up(w * c.h, mh * du);
            c.hib = div_round_up(h * c.v, mv * du);
            c.dw = div_round_up(w * c.h, mh);
            c.dh = div_round_up(h * c.v, mv);
            c.qt = None;
            c.bw = round_up(c.wib, c.h);
            c.bh = round_up(c.hib, c.v);
        }
        self.total_imcu_rows = div_round_up(h, mv * du);
        self.has_multiple_scans = self.comps_in_scan < self.num_components || self.progressive;
        Ok(())
    }

    fn per_scan_setup(&mut self) -> R<()> {
        let du = if self.lossless { 1 } else { 8 };
        if self.comps_in_scan == 1 {
            let ci = self.cur_comp[0];
            let c = &mut self.comps[ci];
            self.mcus_per_row = c.wib;
            c.mcu_w = 1;
            c.mcu_h = 1;
            c.mcu_blocks = 1;
            c.last_col_w = 1;
            let mut tmp = c.hib % c.v;
            if tmp == 0 {
                tmp = c.v;
            }
            c.last_row_h = tmp;
            self.blocks_in_mcu = 1;
            self.mcu_membership[0] = 0;
        } else {
            self.mcus_per_row = div_round_up(self.image_width, self.max_h * du);
            self.blocks_in_mcu = 0;
            for i in 0..self.comps_in_scan {
                let ci = self.cur_comp[i];
                let c = &mut self.comps[ci];
                c.mcu_w = c.h;
                c.mcu_h = c.v;
                c.mcu_blocks = c.h * c.v;
                let mut tmp = c.wib % c.mcu_w;
                if tmp == 0 {
                    tmp = c.mcu_w;
                }
                c.last_col_w = tmp;
                let mut tmp = c.hib % c.mcu_h;
                if tmp == 0 {
                    tmp = c.mcu_h;
                }
                c.last_row_h = tmp;
                let n = c.mcu_blocks;
                if self.blocks_in_mcu + n > 10 {
                    errexit!();
                }
                for _ in 0..n {
                    self.mcu_membership[self.blocks_in_mcu] = i;
                    self.blocks_in_mcu += 1;
                }
            }
        }
        Ok(())
    }

    fn latch_quant_tables(&mut self) -> R<()> {
        for i in 0..self.comps_in_scan {
            let ci = self.cur_comp[i];
            if self.comps[ci].qt.is_some() {
                continue;
            }
            let n = self.comps[ci].tq;
            if n >= 4 || self.qtables[n].is_none() {
                errexit!();
            }
            self.comps[ci].qt = self.qtables[n];
        }
        Ok(())
    }

    fn start_input_pass(&mut self) -> R<()> {
        self.per_scan_setup()?;
        if !self.lossless {
            self.latch_quant_tables()?;
        }
        self.start_pass_entropy()?;
        Ok(())
    }

    /// `consume_markers`; returns `true` for SOS, `false` for EOI.
    fn consume_markers(&mut self) -> R<bool> {
        if self.eoi_reached {
            return Ok(false);
        }
        let sos = self.read_markers()?;
        if sos {
            if self.inheaders {
                self.initial_setup()?;
                self.inheaders = false;
            } else {
                if !self.has_multiple_scans {
                    errexit!(); // JERR_EOI_EXPECTED
                }
                self.start_input_pass()?;
                self.consume_scan()?;
            }
        } else {
            self.eoi_reached = true;
            if self.inheaders && self.saw_sof {
                errexit!(); // JERR_SOF_NO_SOS
            }
        }
        Ok(sos)
    }

    /// `jpeg_read_header(cinfo, FALSE)` repeated while it returns `JPEG_HEADER_TABLES_ONLY`, as
    /// Pillow does.
    pub fn read_header(&mut self) -> R<()> {
        loop {
            // DSTATE_START: reset_input_controller
            self.has_multiple_scans = false;
            self.eoi_reached = false;
            self.inheaders = true;
            self.comps.clear();
            self.input_scan_number = 0;
            self.unread_marker = 0;
            self.saw_soi = false;
            self.saw_sof = false;
            self.discarded_bytes = 0;
            self.coef_bits.clear();
            let sos = self.consume_markers()?;
            if sos {
                self.default_decompress_parms();
                return Ok(());
            }
            // tables-only datastream: jpeg_abort, read the next header
        }
    }

    fn default_decompress_parms(&mut self) {
        self.jpeg_color_space = match self.num_components {
            1 => ColorSpace::Grayscale,
            3 => {
                if self.saw_jfif {
                    ColorSpace::YCbCr
                } else if self.saw_adobe {
                    match self.adobe_transform {
                        0 => ColorSpace::Rgb,
                        _ => ColorSpace::YCbCr,
                    }
                } else {
                    let (c0, c1, c2) = (self.comps[0].id, self.comps[1].id, self.comps[2].id);
                    if c0 == 1 && c1 == 2 && c2 == 3 {
                        if self.lossless {
                            ColorSpace::Rgb
                        } else {
                            ColorSpace::YCbCr
                        }
                    } else if c0 == 82 && c1 == 71 && c2 == 66 {
                        ColorSpace::Rgb
                    } else if self.lossless {
                        ColorSpace::Rgb
                    } else {
                        ColorSpace::YCbCr
                    }
                }
            }
            4 => {
                if self.saw_adobe {
                    match self.adobe_transform {
                        0 => ColorSpace::Cmyk,
                        _ => ColorSpace::Ycck,
                    }
                } else {
                    ColorSpace::Cmyk
                }
            }
            _ => ColorSpace::Unknown,
        };
    }

    // ------------------------------------------------------------------
    // Entropy decoding setup

    fn start_pass_entropy(&mut self) -> R<()> {
        if self.lossless {
            return self.start_pass_lossless();
        }
        if self.arith {
            return self.start_pass_arith();
        }
        if self.progressive {
            return self.start_pass_phuff();
        }
        // start_pass_huff_decoder
        for i in 0..self.comps_in_scan {
            let ci = self.cur_comp[i];
            let (dct, act) = (self.comps[ci].dc_tbl, self.comps[ci].ac_tbl);
            let d = make_derived(if dct < 4 { self.dc_huff[dct].as_ref() } else { None }, true, false)?;
            self.entropy.dc_derived[dct] = Some(std::rc::Rc::new(DerivedBox(d)));
            let a = make_derived(if act < 4 { self.ac_huff[act].as_ref() } else { None }, false, false)?;
            self.entropy.ac_derived[act] = Some(std::rc::Rc::new(DerivedBox(a)));
            self.entropy.last_dc[i] = 0;
        }
        self.entropy.bits_left = 0;
        self.entropy.get_buffer = 0;
        self.entropy.insufficient = false;
        self.entropy.restarts_to_go = self.restart_interval;
        self.kind = ScanKind::Huff;
        Ok(())
    }

    fn start_pass_phuff(&mut self) -> R<()> {
        let is_dc = self.ss == 0;
        let mut bad = false;
        if is_dc {
            if self.se != 0 {
                bad = true;
            }
        } else {
            if self.ss > self.se || self.se >= 64 {
                bad = true;
            }
            if self.comps_in_scan != 1 {
                bad = true;
            }
        }
        if self.ah != 0 && self.al != self.ah - 1 {
            bad = true;
        }
        if self.al > 13 {
            bad = true;
        }
        if bad {
            errexit!();
        }
        self.update_coef_bits();
        self.kind = match (self.ah == 0, is_dc) {
            (true, true) => ScanKind::DcFirst,
            (true, false) => ScanKind::AcFirst,
            (false, true) => ScanKind::DcRefine,
            (false, false) => ScanKind::AcRefine,
        };
        for i in 0..self.comps_in_scan {
            let ci = self.cur_comp[i];
            if is_dc {
                if self.ah == 0 {
                    let t = self.comps[ci].dc_tbl;
                    let d = make_derived(if t < 4 { self.dc_huff[t].as_ref() } else { None }, true, false)?;
                    self.entropy.dc_derived[t] = Some(std::rc::Rc::new(DerivedBox(d)));
                }
            } else {
                let t = self.comps[ci].ac_tbl;
                let d = make_derived(if t < 4 { self.ac_huff[t].as_ref() } else { None }, false, false)?;
                self.entropy.ac_derived[t] = Some(std::rc::Rc::new(DerivedBox(d)));
            }
            self.entropy.last_dc[i] = 0;
        }
        self.entropy.bits_left = 0;
        self.entropy.get_buffer = 0;
        self.entropy.insufficient = false;
        self.entropy.eobrun = 0;
        self.entropy.restarts_to_go = self.restart_interval;
        Ok(())
    }

    /// The progression status update shared by `jdphuff.c` and `jdarith.c`.
    fn update_coef_bits(&mut self) {
        let nc = self.num_components;
        for i in 0..self.comps_in_scan {
            let cindex = self.comps[self.cur_comp[i]].index;
            let lo = self.ss.min(1);
            let hi = self.se.max(9);
            for coefi in lo..=hi {
                let coefi = coefi as usize;
                if coefi >= 64 {
                    continue;
                }
                self.coef_bits[cindex + nc][coefi] =
                    if self.input_scan_number > 1 { self.coef_bits[cindex][coefi] } else { 0 };
            }
            for coefi in self.ss..=self.se {
                let coefi = coefi as usize;
                if coefi >= 64 {
                    continue;
                }
                self.coef_bits[cindex][coefi] = self.al;
            }
        }
    }

    fn start_pass_arith(&mut self) -> R<()> {
        if self.progressive {
            let mut bad = false;
            if self.ss == 0 {
                if self.se != 0 {
                    bad = true;
                }
            } else {
                if self.se < self.ss || self.se > 63 {
                    bad = true;
                }
                if self.comps_in_scan != 1 {
                    bad = true;
                }
            }
            if self.ah != 0 && self.ah - 1 != self.al {
                bad = true;
            }
            if self.al > 13 {
                bad = true;
            }
            if bad {
                errexit!();
            }
            self.update_coef_bits();
            self.kind = match (self.ah == 0, self.ss == 0) {
                (true, true) => ScanKind::ArithDcFirst,
                (true, false) => ScanKind::ArithAcFirst,
                (false, true) => ScanKind::ArithDcRefine,
                (false, false) => ScanKind::ArithAcRefine,
            };
        } else {
            self.kind = ScanKind::Arith;
        }
        for i in 0..self.comps_in_scan {
            let ci = self.cur_comp[i];
            if !self.progressive || (self.ss == 0 && self.ah == 0) {
                let t = self.comps[ci].dc_tbl;
                if t >= 16 {
                    errexit!();
                }
                self.arith_dc_stats[t].fill(0);
                self.entropy.last_dc[i] = 0;
                self.entropy.dc_context[i] = 0;
            }
            if !self.progressive || self.ss != 0 {
                let t = self.comps[ci].ac_tbl;
                if t >= 16 {
                    errexit!();
                }
                self.arith_ac_stats[t].fill(0);
            }
        }
        self.entropy.c = 0;
        self.entropy.a = 0;
        self.entropy.ct = -16;
        self.entropy.insufficient = false;
        self.entropy.restarts_to_go = self.restart_interval;
        Ok(())
    }


    // ------------------------------------------------------------------
    // Scan decoding (jdcoefct.c consume_data)

    fn consume_scan(&mut self) -> R<()> {
        if self.lossless {
            return self.consume_scan_lossless();
        }
        let mut coefs = std::mem::take(&mut self.coefs);
        let r = self.consume_scan_inner(&mut coefs);
        self.coefs = coefs;
        r
    }

    fn consume_scan_inner(&mut self, coefs: &mut [Vec<[i16; 64]>]) -> R<()> {
        let mut blocks: [(usize, usize); 10] = [(0, 0); 10];
        for imcu_row in 0..self.total_imcu_rows {
            let mcu_rows = if self.comps_in_scan > 1 {
                1
            } else {
                let c = &self.comps[self.cur_comp[0]];
                if imcu_row < self.total_imcu_rows - 1 {
                    c.v
                } else {
                    c.last_row_h
                }
            };
            for yoffset in 0..mcu_rows {
                for mcu_col in 0..self.mcus_per_row {
                    let mut blkn = 0;
                    for i in 0..self.comps_in_scan {
                        let ci = self.cur_comp[i];
                        let c = &self.comps[ci];
                        let start_col = mcu_col * c.mcu_w;
                        for yindex in 0..c.mcu_h {
                            let row = imcu_row * c.v + yindex + yoffset;
                            for xindex in 0..c.mcu_w {
                                blocks[blkn] = (ci, row * c.bw + start_col + xindex);
                                blkn += 1;
                            }
                        }
                    }
                    if !self.entropy.insufficient {
                        self.last_good_imcu_row = imcu_row;
                    }
                    self.decode_mcu(coefs, &blocks[..blkn])?;
                }
            }
        }
        Ok(())
    }

    fn decode_mcu(&mut self, coefs: &mut [Vec<[i16; 64]>], blocks: &[(usize, usize)]) -> R<()> {
        match self.kind {
            ScanKind::Huff => self.decode_mcu_huff(coefs, blocks),
            ScanKind::DcFirst => self.decode_mcu_dc_first(coefs, blocks),
            ScanKind::AcFirst => self.decode_mcu_ac_first(coefs, blocks),
            ScanKind::DcRefine => self.decode_mcu_dc_refine(coefs, blocks),
            ScanKind::AcRefine => self.decode_mcu_ac_refine(coefs, blocks),
            ScanKind::Arith => self.arith_decode_mcu(coefs, blocks),
            ScanKind::ArithDcFirst => self.arith_dc_first(coefs, blocks),
            ScanKind::ArithAcFirst => self.arith_ac_first(coefs, blocks),
            ScanKind::ArithDcRefine => self.arith_dc_refine(coefs, blocks),
            ScanKind::ArithAcRefine => self.arith_ac_refine(coefs, blocks),
            ScanKind::Lossless => unreachable!(),
        }
    }

    // ------------------------------------------------------------------
    // Huffman bit reading (jdhuff.c)

    fn load_br(&self) -> BR {
        BR { pos: self.src.pos, get_buffer: self.entropy.get_buffer, bits_left: self.entropy.bits_left }
    }

    fn save_br(&mut self, br: &BR) {
        self.src.pos = br.pos;
        self.entropy.get_buffer = br.get_buffer;
        self.entropy.bits_left = br.bits_left;
    }

    fn fill_bit_buffer(&mut self, br: &mut BR, nbits: i32) -> R<()> {
        let mut no_more = self.unread_marker != 0;
        if !no_more {
            while br.bits_left < MIN_GET_BITS {
                while br.pos >= self.src.avail {
                    self.src.more()?;
                }
                let mut c = self.src.data[br.pos] as u64;
                br.pos += 1;
                if c == 0xff {
                    loop {
                        while br.pos >= self.src.avail {
                            self.src.more()?;
                        }
                        c = self.src.data[br.pos] as u64;
                        br.pos += 1;
                        if c != 0xff {
                            break;
                        }
                    }
                    if c == 0 {
                        c = 0xff;
                    } else {
                        self.unread_marker = c as u8;
                        no_more = true;
                        break;
                    }
                }
                br.get_buffer = (br.get_buffer << 8) | c;
                br.bits_left += 8;
            }
        }
        if no_more && nbits > br.bits_left {
            if !self.entropy.insufficient {
                self.entropy.insufficient = true;
            }
            br.get_buffer <<= (MIN_GET_BITS - br.bits_left) as u32;
            br.bits_left = MIN_GET_BITS;
        }
        Ok(())
    }

    #[inline]
    fn check_bit_buffer(&mut self, br: &mut BR, nbits: i32) -> R<()> {
        if br.bits_left < nbits {
            self.fill_bit_buffer(br, nbits)?;
        }
        Ok(())
    }

    #[inline]
    fn get_bits(br: &mut BR, nbits: i32) -> i32 {
        br.bits_left -= nbits;
        ((br.get_buffer >> br.bits_left as u32) as i32) & ((1i32 << nbits) - 1)
    }

    fn huff_decode(&mut self, br: &mut BR, tbl: &Derived) -> R<i32> {
        let nb;
        if br.bits_left < HUFF_LOOKAHEAD {
            self.fill_bit_buffer(br, 0)?;
            if br.bits_left < HUFF_LOOKAHEAD {
                return self.huff_decode_slow(br, tbl, 1);
            }
        }
        let look = ((br.get_buffer >> (br.bits_left - HUFF_LOOKAHEAD) as u32) as usize) & 0xff;
        nb = tbl.lookup[look] >> HUFF_LOOKAHEAD;
        if nb <= HUFF_LOOKAHEAD {
            br.bits_left -= nb;
            Ok(tbl.lookup[look] & 0xff)
        } else {
            self.huff_decode_slow(br, tbl, nb)
        }
    }

    fn huff_decode_slow(&mut self, br: &mut BR, tbl: &Derived, min_bits: i32) -> R<i32> {
        let mut l = min_bits;
        self.check_bit_buffer(br, l)?;
        let mut code = Self::get_bits(br, l) as i64;
        while code > tbl.maxcode[l as usize] as i64 {
            code <<= 1;
            self.check_bit_buffer(br, 1)?;
            code |= Self::get_bits(br, 1) as i64;
            l += 1;
        }
        if l > 16 {
            return Ok(0); // JWRN_HUFF_BAD_CODE
        }
        Ok(tbl.huffval[((code + tbl.valoffset[l as usize] as i64) & 0xff) as usize] as i32)
    }

    fn process_restart_huff(&mut self) -> R<()> {
        self.discarded_bytes += (self.entropy.bits_left / 8) as u32;
        self.entropy.bits_left = 0;
        self.read_restart_marker()?;
        for i in 0..self.comps_in_scan {
            self.entropy.last_dc[i] = 0;
        }
        self.entropy.eobrun = 0;
        self.entropy.restarts_to_go = self.restart_interval;
        if self.unread_marker == 0 {
            self.entropy.insufficient = false;
        }
        Ok(())
    }

    fn decode_mcu_huff(&mut self, coefs: &mut [Vec<[i16; 64]>], blocks: &[(usize, usize)]) -> R<()> {
        if self.restart_interval != 0 && self.entropy.restarts_to_go == 0 {
            self.process_restart_huff()?;
        }
        if !self.entropy.insufficient {
            let mut br = self.load_br();
            let mut last_dc = self.entropy.last_dc;
            for (blkn, &(ci, bi)) in blocks.iter().enumerate() {
                let dct = self.entropy.dc_derived[self.comps[ci].dc_tbl].clone().unwrap();
                let act = self.entropy.ac_derived[self.comps[ci].ac_tbl].clone().unwrap();
                let mut s = self.huff_decode(&mut br, &dct.0)?;
                if s != 0 {
                    self.check_bit_buffer(&mut br, s)?;
                    let r = Self::get_bits(&mut br, s);
                    s = huff_extend(r, s);
                }
                let sci = self.mcu_membership[blkn];
                s = s.wrapping_add(last_dc[sci]);
                last_dc[sci] = s;
                let block = &mut coefs[ci][bi];
                block[0] = s as i16;
                let mut k = 1usize;
                while k < 64 {
                    let s = self.huff_decode(&mut br, &act.0)?;
                    let r = (s >> 4) as usize;
                    let s = s & 15;
                    if s != 0 {
                        k += r;
                        self.check_bit_buffer(&mut br, s)?;
                        let rr = Self::get_bits(&mut br, s);
                        let v = huff_extend(rr, s);
                        coefs[ci][bi][NATURAL_ORDER[k]] = v as i16;
                    } else {
                        if r != 15 {
                            break;
                        }
                        k += 15;
                    }
                    k += 1;
                }
            }
            self.save_br(&br);
            self.entropy.last_dc = last_dc;
        }
        if self.restart_interval != 0 {
            self.entropy.restarts_to_go = self.entropy.restarts_to_go.wrapping_sub(1);
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Progressive Huffman (jdphuff.c)

    fn decode_mcu_dc_first(&mut self, coefs: &mut [Vec<[i16; 64]>], blocks: &[(usize, usize)]) -> R<()> {
        if self.restart_interval != 0 && self.entropy.restarts_to_go == 0 {
            self.process_restart_huff()?;
        }
        if !self.entropy.insufficient {
            let mut br = self.load_br();
            let mut last_dc = self.entropy.last_dc;
            for (blkn, &(ci, bi)) in blocks.iter().enumerate() {
                let sci = self.mcu_membership[blkn];
                let tbl = self.entropy.dc_derived[self.comps[ci].dc_tbl].clone().unwrap();
                let mut s = self.huff_decode(&mut br, &tbl.0)?;
                if s != 0 {
                    self.check_bit_buffer(&mut br, s)?;
                    let r = Self::get_bits(&mut br, s);
                    s = huff_extend(r, s);
                }
                let last = last_dc[sci];
                if (last >= 0 && s > i32::MAX - last) || (last < 0 && s < i32::MIN - last) {
                    errexit!();
                }
                s += last;
                last_dc[sci] = s;
                coefs[ci][bi][0] = ((s as u32) << self.al) as i32 as i16;
            }
            self.save_br(&br);
            self.entropy.last_dc = last_dc;
        }
        if self.restart_interval != 0 {
            self.entropy.restarts_to_go = self.entropy.restarts_to_go.wrapping_sub(1);
        }
        Ok(())
    }

    fn decode_mcu_ac_first(&mut self, coefs: &mut [Vec<[i16; 64]>], blocks: &[(usize, usize)]) -> R<()> {
        if self.restart_interval != 0 && self.entropy.restarts_to_go == 0 {
            self.process_restart_huff()?;
        }
        if !self.entropy.insufficient {
            let mut eobrun = self.entropy.eobrun;
            if eobrun > 0 {
                eobrun -= 1;
            } else {
                let mut br = self.load_br();
                let (ci, bi) = blocks[0];
                let tbl = self.entropy.ac_derived[self.comps[ci].ac_tbl].clone().unwrap();
                let mut k = self.ss as usize;
                while k <= self.se as usize {
                    let s = self.huff_decode(&mut br, &tbl.0)?;
                    let r = s >> 4;
                    let s = s & 15;
                    if s != 0 {
                        k += r as usize;
                        self.check_bit_buffer(&mut br, s)?;
                        let rr = Self::get_bits(&mut br, s);
                        let v = huff_extend(rr, s);
                        coefs[ci][bi][NATURAL_ORDER[k]] = ((v as u32) << self.al) as i32 as i16;
                    } else if r == 15 {
                        k += 15;
                    } else {
                        eobrun = 1u32 << r;
                        if r != 0 {
                            self.check_bit_buffer(&mut br, r)?;
                            let rr = Self::get_bits(&mut br, r);
                            eobrun = eobrun.wrapping_add(rr as u32);
                        }
                        eobrun = eobrun.wrapping_sub(1);
                        break;
                    }
                    k += 1;
                }
                self.save_br(&br);
            }
            self.entropy.eobrun = eobrun;
        }
        if self.restart_interval != 0 {
            self.entropy.restarts_to_go = self.entropy.restarts_to_go.wrapping_sub(1);
        }
        Ok(())
    }

    fn decode_mcu_dc_refine(&mut self, coefs: &mut [Vec<[i16; 64]>], blocks: &[(usize, usize)]) -> R<()> {
        if self.restart_interval != 0 && self.entropy.restarts_to_go == 0 {
            self.process_restart_huff()?;
        }
        let p1 = 1i32 << self.al;
        let mut br = self.load_br();
        for &(ci, bi) in blocks {
            self.check_bit_buffer(&mut br, 1)?;
            if Self::get_bits(&mut br, 1) != 0 {
                let b = &mut coefs[ci][bi][0];
                *b = ((*b as i32) | p1) as i16;
            }
        }
        self.save_br(&br);
        if self.restart_interval != 0 {
            self.entropy.restarts_to_go = self.entropy.restarts_to_go.wrapping_sub(1);
        }
        Ok(())
    }

    fn decode_mcu_ac_refine(&mut self, coefs: &mut [Vec<[i16; 64]>], blocks: &[(usize, usize)]) -> R<()> {
        if self.restart_interval != 0 && self.entropy.restarts_to_go == 0 {
            self.process_restart_huff()?;
        }
        if !self.entropy.insufficient {
            let se = self.se as usize;
            let p1 = 1i32 << self.al;
            let m1 = ((-1i32 as u32) << self.al) as i32;
            let mut br = self.load_br();
            let mut eobrun = self.entropy.eobrun;
            let (ci, bi) = blocks[0];
            let tbl = self.entropy.ac_derived[self.comps[ci].ac_tbl].clone().unwrap();
            let mut newnz: Vec<usize> = Vec::new();
            let mut k = self.ss as usize;
            let res: R<()> = (|| {
                if eobrun == 0 {
                    while k <= se {
                        let s0 = self.huff_decode(&mut br, &tbl.0)?;
                        let mut r = s0 >> 4;
                        let mut s = s0 & 15;
                        if s != 0 {
                            self.check_bit_buffer(&mut br, 1)?;
                            s = if Self::get_bits(&mut br, 1) != 0 { p1 } else { m1 };
                        } else if r != 15 {
                            eobrun = 1u32 << r;
                            if r != 0 {
                                self.check_bit_buffer(&mut br, r)?;
                                let rr = Self::get_bits(&mut br, r);
                                eobrun = eobrun.wrapping_add(rr as u32);
                            }
                            break;
                        }
                        loop {
                            let pos = NATURAL_ORDER[k];
                            let cur = coefs[ci][bi][pos];
                            if cur != 0 {
                                self.check_bit_buffer(&mut br, 1)?;
                                if Self::get_bits(&mut br, 1) != 0 && ((cur as i32) & p1) == 0 {
                                    let nv = if cur >= 0 {
                                        (cur as i32).wrapping_add(p1 as i16 as i32)
                                    } else {
                                        (cur as i32).wrapping_add(m1 as i16 as i32)
                                    };
                                    coefs[ci][bi][pos] = nv as i16;
                                }
                            } else {
                                r -= 1;
                                if r < 0 {
                                    break;
                                }
                            }
                            k += 1;
                            if k > se {
                                break;
                            }
                        }
                        if s != 0 {
                            let pos = NATURAL_ORDER[k];
                            coefs[ci][bi][pos] = s as i16;
                            newnz.push(pos);
                        }
                        k += 1;
                    }
                }
                if eobrun > 0 {
                    while k <= se {
                        let pos = NATURAL_ORDER[k];
                        let cur = coefs[ci][bi][pos];
                        if cur != 0 {
                            self.check_bit_buffer(&mut br, 1)?;
                            if Self::get_bits(&mut br, 1) != 0 && ((cur as i32) & p1) == 0 {
                                let nv = if cur >= 0 {
                                    (cur as i32).wrapping_add(p1 as i16 as i32)
                                } else {
                                    (cur as i32).wrapping_add(m1 as i16 as i32)
                                };
                                coefs[ci][bi][pos] = nv as i16;
                            }
                        }
                        k += 1;
                    }
                    eobrun -= 1;
                }
                Ok(())
            })();
            if let Err(e) = res {
                for &pos in newnz.iter().rev() {
                    coefs[ci][bi][pos] = 0;
                }
                return Err(e);
            }
            self.save_br(&br);
            self.entropy.eobrun = eobrun;
        }
        if self.restart_interval != 0 {
            self.entropy.restarts_to_go = self.entropy.restarts_to_go.wrapping_sub(1);
        }
        Ok(())
    }

}

fn div_round_up(a: usize, b: usize) -> usize {
    (a + b - 1) / b
}

fn round_up(a: usize, b: usize) -> usize {
    div_round_up(a, b) * b
}

#[inline]
fn huff_extend(x: i32, s: i32) -> i32 {
    if x < (1 << (s - 1)) {
        x.wrapping_add(((-1i32 as u32) << s) as i32 + 1)
    } else {
        x
    }
}
