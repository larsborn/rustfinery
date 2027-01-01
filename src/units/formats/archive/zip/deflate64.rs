//! The Deflate64 decoder of `refinery.lib.seven.deflate` with the bit reader and the Huffman
//! decoders of `refinery.lib.seven.huffman`, which the legacy methods of ZIP use as well. These
//! are literal ports: what is decoded from a damaged stream depends on their details.

const NUM_BIG_VALUE_BITS: u32 = 32;
const VALUE_MASK: u64 = (1 << 24) - 1;

fn invert(byte: u8) -> u8 {
    byte.reverse_bits()
}

/// `BitLDecoder`: reads bits from the low end of each byte. Bytes that are read behind the end
/// of the data are 0xFF and are counted.
pub struct BitLDecoder<'a> {
    data: &'a [u8],
    cursor: usize,
    bit_pos: u32,
    value: u64,
    normal_value: u64,
    num_extra_bytes: u32,
}

/// Something that Huffman codes can be decoded from: `BitDecoderBase`.
pub trait BitSource {
    fn get_value(&mut self, num_bits: u32) -> u32;
    fn move_position(&mut self, num_bits: u32);
}

impl<'a> BitLDecoder<'a> {
    pub fn new(data: &'a [u8]) -> BitLDecoder<'a> {
        BitLDecoder { data, cursor: 0, bit_pos: NUM_BIG_VALUE_BITS, value: 0, normal_value: 0, num_extra_bytes: 0 }
    }

    pub fn read_direct_byte(&mut self) -> u8 {
        match self.data.get(self.cursor) {
            Some(byte) => {
                self.cursor += 1;
                *byte
            }
            None => {
                self.num_extra_bytes += 1;
                0xFF
            }
        }
    }

    pub fn there_are_data_in_bit_buffer(&self) -> bool {
        self.bit_pos != NUM_BIG_VALUE_BITS
    }

    fn normalize(&mut self) {
        while self.bit_pos >= 8 {
            let byte = self.read_direct_byte();
            self.normal_value |= (byte as u64) << (NUM_BIG_VALUE_BITS - self.bit_pos);
            self.bit_pos -= 8;
            self.value = ((self.value & 0xFF_FFFF) << 8) | invert(byte) as u64;
        }
    }

    pub fn read_bits(&mut self, num_bits: u32) -> u32 {
        self.normalize();
        let result = self.normal_value & ((1u64 << num_bits) - 1);
        self.move_position(num_bits);
        result as u32
    }

    pub fn extra_bits_were_read(&self) -> bool {
        self.num_extra_bytes > 4
            || (NUM_BIG_VALUE_BITS as i64 - self.bit_pos as i64) < ((self.num_extra_bytes as i64) << 3)
    }

    pub fn extra_bits_were_read_fast(&self) -> bool {
        self.num_extra_bytes > 4
    }

    pub fn align_to_byte(&mut self) {
        self.move_position(NUM_BIG_VALUE_BITS.wrapping_sub(self.bit_pos) & 7);
    }

    pub fn read_aligned_byte(&mut self) -> u8 {
        if self.bit_pos == NUM_BIG_VALUE_BITS {
            return self.read_direct_byte();
        }
        let byte = self.normal_value as u8;
        self.move_position(8);
        byte
    }
}

impl BitSource for BitLDecoder<'_> {
    fn get_value(&mut self, num_bits: u32) -> u32 {
        self.normalize();
        (((self.value >> (8 - self.bit_pos)) & VALUE_MASK) >> (24 - num_bits)) as u32
    }

    fn move_position(&mut self, num_bits: u32) {
        self.bit_pos += num_bits;
        self.normal_value >>= num_bits;
    }
}

/// `HuffmanStartOutOfBounds`: the code lengths describe more codes than there are.
#[derive(Debug)]
pub struct Oversubscribed;

pub const INVALID_SYMBOL: u32 = 0xFFFF_FFFF;

/// `HuffmanDecoder` with a table of nine bits.
pub struct HuffmanDecoder {
    num_bits_max: u32,
    num_symbols: usize,
    limits: Vec<u32>,
    poses: Vec<u32>,
    lens: Vec<u32>,
    symbols: Vec<u32>,
}

const TABLE_BITS: u32 = 9;

impl HuffmanDecoder {
    pub fn new(num_bits_max: u32, num_symbols: usize) -> HuffmanDecoder {
        HuffmanDecoder {
            num_bits_max,
            num_symbols,
            limits: vec![0; num_bits_max as usize + 2],
            poses: vec![0; num_bits_max as usize + 1],
            lens: vec![0; 1 << TABLE_BITS],
            symbols: vec![0; num_symbols],
        }
    }

    pub fn build(&mut self, lens: &[u8]) -> Result<(), Oversubscribed> {
        let max = self.num_bits_max as usize;
        let max_value = 1u32 << max;
        let mut counts = vec![0u32; max + 1];
        for sym in 0..self.num_symbols {
            counts[lens[sym] as usize] += 1;
        }
        self.limits[0] = 0;
        let mut start_pos = 0u32;
        let mut count_sum = 0u32;
        for i in 1..=max {
            let count = counts[i];
            start_pos += count << (max - i);
            if start_pos > max_value {
                return Err(Oversubscribed);
            }
            self.limits[i] = start_pos;
            counts[i] = count_sum;
            self.poses[i] = count_sum;
            count_sum += count;
        }
        counts[0] = count_sum;
        self.poses[0] = count_sum;
        self.limits[max + 1] = max_value;
        for sym in 0..self.num_symbols {
            let len = lens[sym] as usize;
            if len == 0 {
                continue;
            }
            let mut offset = counts[len];
            counts[len] += 1;
            self.symbols[offset as usize] = sym as u32;
            if len <= TABLE_BITS as usize {
                offset -= self.poses[len];
                let num = 1usize << (TABLE_BITS as usize - len);
                let val = len as u32 | ((sym as u32) << 4);
                let pos = (self.limits[len - 1] >> (max - TABLE_BITS as usize)) as usize
                    + ((offset as usize) << (TABLE_BITS as usize - len));
                for k in 0..num {
                    self.lens[pos + k] = val;
                }
            }
        }
        Ok(())
    }

    pub fn decode(&self, bits: &mut impl BitSource) -> u32 {
        let max = self.num_bits_max;
        let val = bits.get_value(max);
        if val < self.limits[TABLE_BITS as usize] {
            let pair = self.lens[(val >> (max - TABLE_BITS)) as usize];
            bits.move_position(pair & 0xF);
            return pair >> 4;
        }
        let mut num_bits = TABLE_BITS + 1;
        while val >= self.limits[num_bits as usize] {
            num_bits += 1;
        }
        if num_bits > max {
            return INVALID_SYMBOL;
        }
        bits.move_position(num_bits);
        let index = self.poses[num_bits as usize] + ((val - self.limits[num_bits as usize - 1]) >> (max - num_bits));
        self.symbols[index as usize]
    }
}

/// `HuffmanDecoder7b`: codes of at most seven bits.
struct HuffmanDecoder7b {
    num_symbols: usize,
    lens: [u8; 128],
}

impl HuffmanDecoder7b {
    fn build(&mut self, lens: &[u8]) -> Result<(), Oversubscribed> {
        const MAX: usize = 7;
        let mut counts = [0u32; MAX + 1];
        let mut poses = [0u32; MAX + 1];
        let mut limits = [0u32; MAX + 1];
        for sym in 0..self.num_symbols {
            counts[lens[sym] as usize] += 1;
        }
        let max_value = 1u32 << MAX;
        let mut start_pos = 0u32;
        let mut count_sum = 0u32;
        for i in 1..=MAX {
            let count = counts[i];
            start_pos += count << (MAX - i);
            if start_pos > max_value {
                return Err(Oversubscribed);
            }
            limits[i] = start_pos;
            counts[i] = count_sum;
            poses[i] = count_sum;
            count_sum += count;
        }
        for sym in 0..self.num_symbols {
            let len = lens[sym] as usize;
            if len == 0 {
                continue;
            }
            let mut offset = counts[len];
            counts[len] += 1;
            offset -= poses[len];
            let num = 1usize << (MAX - len);
            let val = (len | (sym << 3)) as u8;
            let pos = limits[len - 1] as usize + ((offset as usize) << (MAX - len));
            for k in 0..num {
                self.lens[pos + k] = val;
            }
        }
        for k in limits[MAX] as usize..1 << MAX {
            self.lens[k] = 0xF8;
        }
        Ok(())
    }

    fn decode(&self, bits: &mut BitLDecoder) -> u32 {
        let val = bits.get_value(7);
        let pair = self.lens[val as usize];
        bits.move_position((pair & 7) as u32);
        (pair >> 3) as u32
    }
}

/// Appends `length` bytes that start `distance` bytes before the end of the buffer.
pub fn replay(buffer: &mut Vec<u8>, distance: usize, length: usize) {
    let start = buffer.len() - distance;
    buffer.reserve(length);
    for k in 0..length {
        let byte = buffer[start + k];
        buffer.push(byte);
    }
}

const FIXED_MAIN_TABLE_SIZE: usize = 288;
const FIXED_DIST_TABLE_SIZE: usize = 32;
const MAIN_TABLE_SIZE: u32 = 257 + 29;
const LEVEL_TABLE_SIZE: usize = 19;
const SYMBOL_END_OF_BLOCK: u32 = 0x100;
const SYMBOL_MATCH: u32 = 0x101;

const LEN_START: [u8; 31] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0a, 0x0c, 0x0e, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x28, 0x30,
    0x38, 0x40, 0x50, 0x60, 0x70, 0x80, 0xa0, 0xc0, 0xe0, 0x00, 0x00, 0x00,
];
const LEN_DIRECT_BITS: [u8; 31] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16, 0, 0,
];
const DIST_START: [u32; 32] = [
    0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0006, 0x0008, 0x000C, 0x0010, 0x0018, 0x0020, 0x0030, 0x0040, 0x0060,
    0x0080, 0x00C0, 0x0100, 0x0180, 0x0200, 0x0300, 0x0400, 0x0600, 0x0800, 0x0C00, 0x1000, 0x1800, 0x2000, 0x3000,
    0x4000, 0x6000, 0x8000, 0xC000,
];
const DIST_DIRECT_BITS: [u8; 32] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14];
const CODE_LENGTH_ALPHABET_ORDER: [u8; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

const LEN_ID_FINISHED: i64 = -1;

/// `Deflate` with `df64=True`.
struct Deflate64<'a> {
    dst: Vec<u8>,
    bits: BitLDecoder<'a>,
    main_decoder: HuffmanDecoder,
    dist_decoder: HuffmanDecoder,
    level_decoder: HuffmanDecoder7b,
    stored_block_size: u32,
    is_final_block: bool,
    stored_mode: bool,
    num_dist_levels: u32,
    need_to_read_table: bool,
    leftover_replay_size: i64,
    leftover_replay_dist: u32,
}

impl Deflate64<'_> {
    fn decode_levels(&mut self, levels: &mut [u8], num_symbols: usize) -> bool {
        let mut i = 0;
        while i < num_symbols {
            let mut sym = self.level_decoder.decode(&mut self.bits);
            if sym < 16 {
                levels[i] = sym as u8;
                i += 1;
                continue;
            }
            if sym >= LEVEL_TABLE_SIZE as u32 {
                return false;
            }
            let (num_bits, mut num, symbol);
            if sym == 16 {
                if i == 0 {
                    return false;
                }
                num_bits = 2;
                num = 0;
                symbol = levels[i - 1];
            } else {
                sym -= 17;
                sym <<= 2;
                num_bits = 3 + sym;
                num = (sym << 1) as usize;
                symbol = 0;
            }
            num += i + 3 + self.bits.read_bits(num_bits) as usize;
            if num > num_symbols {
                return false;
            }
            loop {
                levels[i] = symbol;
                i += 1;
                if i >= num {
                    break;
                }
            }
        }
        true
    }

    fn read_aligned_u16(&mut self) -> u32 {
        let low = self.bits.read_aligned_byte() as u32;
        low | (self.bits.read_aligned_byte() as u32) << 8
    }

    fn read_tables(&mut self) -> Result<bool, Oversubscribed> {
        self.is_final_block = self.bits.read_bits(1) == 1;
        if self.bits.extra_bits_were_read() {
            return Ok(false);
        }
        let block_type = self.bits.read_bits(2);
        if block_type > 2 {
            return Ok(false);
        }
        if self.bits.extra_bits_were_read() {
            return Ok(false);
        }
        if block_type == 0 {
            self.stored_mode = true;
            self.bits.align_to_byte();
            self.stored_block_size = self.read_aligned_u16();
            return Ok(self.stored_block_size == !self.read_aligned_u16() & 0xFFFF);
        }
        self.stored_mode = false;
        let mut main_levels = [0u8; FIXED_MAIN_TABLE_SIZE];
        let mut dist_levels = [0u8; FIXED_DIST_TABLE_SIZE];
        if block_type == 1 {
            main_levels[..144].fill(8);
            main_levels[144..256].fill(9);
            main_levels[256..280].fill(7);
            main_levels[280..288].fill(8);
            dist_levels.fill(5);
            self.num_dist_levels = 32;
        } else {
            let num_lit_len_levels = self.bits.read_bits(5) as usize + 257;
            self.num_dist_levels = self.bits.read_bits(5) + 1;
            let num_level_codes = self.bits.read_bits(4) as usize + 4;
            let mut level_levels = [0u8; LEVEL_TABLE_SIZE];
            for (i, position) in CODE_LENGTH_ALPHABET_ORDER.iter().enumerate() {
                level_levels[*position as usize] = if i < num_level_codes { self.bits.read_bits(3) as u8 } else { 0 };
            }
            if self.bits.extra_bits_were_read() {
                return Ok(false);
            }
            self.level_decoder.build(&level_levels)?;
            let mut levels = [0u8; FIXED_MAIN_TABLE_SIZE + FIXED_DIST_TABLE_SIZE];
            let num_dist_levels = self.num_dist_levels as usize;
            if !self.decode_levels(&mut levels, num_lit_len_levels + num_dist_levels) {
                return Ok(false);
            }
            if self.bits.extra_bits_were_read() {
                return Ok(false);
            }
            main_levels[..num_lit_len_levels].copy_from_slice(&levels[..num_lit_len_levels]);
            dist_levels[..num_dist_levels].copy_from_slice(&levels[num_lit_len_levels..][..num_dist_levels]);
        }
        self.main_decoder.build(&main_levels)?;
        self.dist_decoder.build(&dist_levels)?;
        Ok(true)
    }

    fn decode_block(&mut self, mut size: usize) -> Result<bool, Oversubscribed> {
        if self.leftover_replay_size == LEN_ID_FINISHED {
            return Ok(true);
        }
        let carry = (self.leftover_replay_size as usize).min(size);
        if carry > 0 {
            size -= carry;
            replay(&mut self.dst, self.leftover_replay_dist as usize + 1, carry);
            self.leftover_replay_size -= carry as i64;
        }
        while size > 0 {
            if self.bits.extra_bits_were_read() {
                return Ok(false);
            }
            if self.need_to_read_table {
                if self.is_final_block {
                    self.leftover_replay_size = LEN_ID_FINISHED;
                    break;
                }
                if !self.read_tables()? {
                    return Ok(false);
                }
                if self.bits.extra_bits_were_read() {
                    return Ok(false);
                }
                self.need_to_read_table = false;
            }
            if self.stored_mode {
                while self.stored_block_size > 0 && size > 0 && self.bits.there_are_data_in_bit_buffer() {
                    let byte = self.bits.read_aligned_byte();
                    self.dst.push(byte);
                    self.stored_block_size -= 1;
                    size -= 1;
                }
                while self.stored_block_size > 0 && size > 0 {
                    let byte = self.bits.read_direct_byte();
                    self.dst.push(byte);
                    self.stored_block_size -= 1;
                    size -= 1;
                }
                self.need_to_read_table = self.stored_block_size == 0;
                continue;
            }
            while size > 0 {
                if self.bits.extra_bits_were_read_fast() {
                    return Ok(false);
                }
                let sym = self.main_decoder.decode(&mut self.bits);
                if sym < 0x100 {
                    self.dst.push(sym as u8);
                    size -= 1;
                } else if sym == SYMBOL_END_OF_BLOCK {
                    self.need_to_read_table = true;
                    break;
                } else if sym >= MAIN_TABLE_SIZE {
                    return Ok(false);
                } else {
                    let slot = (sym - SYMBOL_MATCH) as usize;
                    let mut length =
                        LEN_START[slot] as usize + 3 + self.bits.read_bits(LEN_DIRECT_BITS[slot] as u32) as usize;
                    let loc = length.min(size);
                    let slot = self.dist_decoder.decode(&mut self.bits);
                    if slot >= self.num_dist_levels {
                        return Ok(false);
                    }
                    let distance =
                        DIST_START[slot as usize] + self.bits.read_bits(DIST_DIRECT_BITS[slot as usize] as u32);
                    if distance as usize + 1 > self.dst.len() {
                        return Ok(false);
                    }
                    replay(&mut self.dst, distance as usize + 1, loc);
                    size -= loc;
                    length -= loc;
                    if length != 0 {
                        self.leftover_replay_size = length as i64;
                        self.leftover_replay_dist = distance;
                        break;
                    }
                }
            }
        }
        Ok(!self.bits.extra_bits_were_read())
    }
}

/// Decodes a Deflate64 stream like the reference: when the stream is damaged or incomplete,
/// what was decoded until then is the result. Only a set of code lengths that describes too
/// many codes is an error.
pub fn deflate64(data: &[u8]) -> Result<Vec<u8>, Oversubscribed> {
    let mut decoder = Deflate64 {
        dst: Vec::new(),
        bits: BitLDecoder::new(data),
        main_decoder: HuffmanDecoder::new(15, FIXED_MAIN_TABLE_SIZE),
        dist_decoder: HuffmanDecoder::new(15, FIXED_DIST_TABLE_SIZE),
        level_decoder: HuffmanDecoder7b { num_symbols: LEVEL_TABLE_SIZE, lens: [0; 128] },
        stored_block_size: 0,
        is_final_block: false,
        stored_mode: false,
        num_dist_levels: 0,
        need_to_read_table: true,
        leftover_replay_size: 0,
        leftover_replay_dist: 0,
    };
    loop {
        if !decoder.decode_block(1 << 20)? {
            break;
        }
        if decoder.leftover_replay_size == LEN_ID_FINISHED {
            break;
        }
    }
    Ok(decoder.dst)
}
