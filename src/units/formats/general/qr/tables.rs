//! Port of `refinery.lib.qr.tables`.

pub const FINDER_SIZE: usize = 7;
pub const TIMING_LINE: usize = 6;

pub fn version_size(version: i64) -> i64 {
    4 * version + 17
}

pub fn size_version(size: usize) -> usize {
    (size - 17) / 4
}

/// `ECLevel` in the order of the format information: M, L, H, Q.
pub const EC_M: usize = 0;
pub const EC_L: usize = 1;

pub mod mode {
    pub const END: u32 = 0b0000;
    pub const NUMERIC: u32 = 0b0001;
    pub const ALPHANUMERIC: u32 = 0b0010;
    pub const SERIES: u32 = 0b0011;
    pub const BYTE: u32 = 0b0100;
    pub const PRODUCT_DATA: u32 = 0b0101;
    pub const CHARACTER_SET: u32 = 0b0111;
    pub const KANJI: u32 = 0b1000;
    pub const INDUSTRY: u32 = 0b1001;
    pub const HANZI: u32 = 0b1101;
}

/// The rows and columns of both copies of the format information, most significant bit first.
pub fn format_places(size: usize) -> [Vec<(usize, usize)>; 2] {
    let before: Vec<usize> = (0..9).filter(|&k| k != TIMING_LINE).collect();
    let mut first: Vec<(usize, usize)> = before.iter().map(|&k| (8, k)).collect();
    first.extend(before[..before.len() - 1].iter().rev().map(|&k| (k, 8)));
    let mut second: Vec<(usize, usize)> = (0..7).map(|k| (size - 1 - k, 8)).collect();
    second.extend((0..8).map(|k| (8, size - 8 + k)));
    [first, second]
}

/// The modules that hold no data: `None` where the module holds data, `Some(None)` for the
/// format and version information, `Some(Some(dark))` for the fixed ones. Row by row.
pub fn function_modules(size: usize) -> Vec<Option<Option<bool>>> {
    let mut modules: Vec<Option<Option<bool>>> = vec![None; size * size];
    let version = size_version(size);
    let last = size as i64 - 1;
    let square = |modules: &mut Vec<Option<Option<bool>>>, row: i64, column: i64, reach: i64, light: &[i64]| {
        for r in (row - reach).max(0)..=(row + reach).min(last) {
            for c in (column - reach).max(0)..=(column + reach).min(last) {
                let d = (r - row).abs().max((c - column).abs());
                modules[r as usize * size + c as usize] = Some(Some(!light.contains(&d)));
            }
        }
    };
    for (row, column) in [(3, 3), (3, last - 3), (last - 3, 3)] {
        square(&mut modules, row, column, 4, &[2, 4]);
    }
    let positions = alignment_positions(version);
    for &r in positions {
        for &c in positions {
            if modules[r * size + c].is_none() {
                square(&mut modules, r as i64, c as i64, 2, &[1]);
            }
        }
    }
    for k in 0..size {
        if modules[TIMING_LINE * size + k].is_none() {
            modules[TIMING_LINE * size + k] = Some(Some(k % 2 == 0));
        }
        if modules[k * size + TIMING_LINE].is_none() {
            modules[k * size + TIMING_LINE] = Some(Some(k % 2 == 0));
        }
    }
    for places in format_places(size) {
        for (r, c) in places {
            modules[r * size + c] = Some(None);
        }
    }
    modules[(size - 8) * size + 8] = Some(Some(true));
    if version >= 7 {
        for k in 0..18 {
            let (across, down) = (k / 3, k % 3);
            modules[across * size + size - 11 + down] = Some(None);
            modules[(size - 11 + down) * size + across] = Some(None);
        }
    }
    modules
}

const ALIGNMENT: [&[usize]; 41] = [
    &[],
    &[],
    &[6, 18],
    &[6, 22],
    &[6, 26],
    &[6, 30],
    &[6, 34],
    &[6, 22, 38],
    &[6, 24, 42],
    &[6, 26, 46],
    &[6, 28, 50],
    &[6, 30, 54],
    &[6, 32, 58],
    &[6, 34, 62],
    &[6, 26, 46, 66],
    &[6, 26, 48, 70],
    &[6, 26, 50, 74],
    &[6, 30, 54, 78],
    &[6, 30, 56, 82],
    &[6, 30, 58, 86],
    &[6, 34, 62, 90],
    &[6, 28, 50, 72, 94],
    &[6, 26, 50, 74, 98],
    &[6, 30, 54, 78, 102],
    &[6, 28, 54, 80, 106],
    &[6, 32, 58, 84, 110],
    &[6, 30, 58, 86, 114],
    &[6, 34, 62, 90, 118],
    &[6, 26, 50, 74, 98, 122],
    &[6, 30, 54, 78, 102, 126],
    &[6, 26, 52, 78, 104, 130],
    &[6, 30, 56, 82, 108, 134],
    &[6, 34, 60, 86, 112, 138],
    &[6, 30, 58, 86, 114, 142],
    &[6, 34, 62, 90, 118, 146],
    &[6, 30, 54, 78, 102, 126, 150],
    &[6, 24, 50, 76, 102, 128, 154],
    &[6, 28, 54, 80, 106, 132, 158],
    &[6, 32, 58, 84, 110, 136, 162],
    &[6, 26, 54, 82, 110, 138, 166],
    &[6, 30, 58, 86, 114, 142, 170],
];

/// `ALIGNMENT_POSITIONS[version]` for versions 1 to 40.
pub fn alignment_positions(version: usize) -> &'static [usize] {
    ALIGNMENT[version]
}

pub const LARGEST_VERSION: i64 = 40;

const EC_BLOCKS: [[(usize, usize); 4]; 41] = [
    [(0, 0); 4],
    [(1, 10), (1, 7), (1, 17), (1, 13)],
    [(1, 16), (1, 10), (1, 28), (1, 22)],
    [(1, 26), (1, 15), (2, 22), (2, 18)],
    [(2, 18), (1, 20), (4, 16), (2, 26)],
    [(2, 24), (1, 26), (4, 22), (4, 18)],
    [(4, 16), (2, 18), (4, 28), (4, 24)],
    [(4, 18), (2, 20), (5, 26), (6, 18)],
    [(4, 22), (2, 24), (6, 26), (6, 22)],
    [(5, 22), (2, 30), (8, 24), (8, 20)],
    [(5, 26), (4, 18), (8, 28), (8, 24)],
    [(5, 30), (4, 20), (11, 24), (8, 28)],
    [(8, 22), (4, 24), (11, 28), (10, 26)],
    [(9, 22), (4, 26), (16, 22), (12, 24)],
    [(9, 24), (4, 30), (16, 24), (16, 20)],
    [(10, 24), (6, 22), (18, 24), (12, 30)],
    [(10, 28), (6, 24), (16, 30), (17, 24)],
    [(11, 28), (6, 28), (19, 28), (16, 28)],
    [(13, 26), (6, 30), (21, 28), (18, 28)],
    [(14, 26), (7, 28), (25, 26), (21, 26)],
    [(16, 26), (8, 28), (25, 28), (20, 30)],
    [(17, 26), (8, 28), (25, 30), (23, 28)],
    [(17, 28), (9, 28), (34, 24), (23, 30)],
    [(18, 28), (9, 30), (30, 30), (25, 30)],
    [(20, 28), (10, 30), (32, 30), (27, 30)],
    [(21, 28), (12, 26), (35, 30), (29, 30)],
    [(23, 28), (12, 28), (37, 30), (34, 28)],
    [(25, 28), (12, 30), (40, 30), (34, 30)],
    [(26, 28), (13, 30), (42, 30), (35, 30)],
    [(28, 28), (14, 30), (45, 30), (38, 30)],
    [(29, 28), (15, 30), (48, 30), (40, 30)],
    [(31, 28), (16, 30), (51, 30), (43, 30)],
    [(33, 28), (17, 30), (54, 30), (45, 30)],
    [(35, 28), (18, 30), (57, 30), (48, 30)],
    [(37, 28), (19, 30), (60, 30), (51, 30)],
    [(38, 28), (19, 30), (63, 30), (53, 30)],
    [(40, 28), (20, 30), (66, 30), (56, 30)],
    [(43, 28), (21, 30), (70, 30), (59, 30)],
    [(45, 28), (22, 30), (74, 30), (62, 30)],
    [(47, 28), (24, 30), (77, 30), (65, 30)],
    [(49, 28), (25, 30), (81, 30), (68, 30)],
];

/// The number of blocks and of correction codewords per block.
pub fn ec_blocks(version: usize, level: usize) -> (usize, usize) {
    EC_BLOCKS[version][level]
}

/// `EC_RESERVED`.
pub fn ec_reserved(version: usize, level: usize) -> usize {
    match (version, level) {
        (1, EC_L) => 3,
        (1, EC_M) => 2,
        (2, EC_L) => 2,
        _ => 0,
    }
}

pub const FORMAT_INFO_STRINGS: [u32; 32] = [
    0x5412, 0x5125, 0x5E7C, 0x5B4B, 0x45F9, 0x40CE, 0x4F97, 0x4AA0, 0x77C4, 0x72F3, 0x7DAA, 0x789D, 0x662F, 0x6318,
    0x6C41, 0x6976, 0x1689, 0x13BE, 0x1CE7, 0x19D0, 0x0762, 0x0255, 0x0D0C, 0x083B, 0x355F, 0x3068, 0x3F31, 0x3A06,
    0x24B4, 0x2183, 0x2EDA, 0x2BED,
];

/// `MASK_FUNCTIONS[mask](r, c)`.
pub fn mask(pattern: usize, r: usize, c: usize) -> bool {
    match pattern {
        0 => (r + c) % 2 == 0,
        1 => r % 2 == 0,
        2 => c % 3 == 0,
        3 => (r + c) % 3 == 0,
        4 => (r / 2 + c / 3) % 2 == 0,
        5 => (r * c) % 2 + (r * c) % 3 == 0,
        6 => ((r * c) % 2 + (r * c) % 3) % 2 == 0,
        _ => ((r + c) % 2 + (r * c) % 3) % 2 == 0,
    }
}

pub const ALPHANUMERIC_CHARSET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// `char_count_bits(mode, version)` for the modes of text.
pub fn char_count_bits(m: u32, version: usize) -> usize {
    let bits: [usize; 3] = match m {
        mode::NUMERIC => [10, 12, 14],
        mode::ALPHANUMERIC => [9, 11, 13],
        mode::BYTE => [8, 16, 16],
        _ => [8, 10, 12],
    };
    bits[(version > 9) as usize + (version > 26) as usize]
}
