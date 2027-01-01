//! What the RAR decompression engines share: a port of `refinery.lib.unrar.unpack` and of the
//! Huffman decoding tables of `refinery.lib.unrar.unpack50`.

use super::reader::BitInput;
use super::RarError;

pub type R<T> = std::result::Result<T, RarError>;

pub const L_DECODE: [u64; 28] =
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224];
pub const L_BITS: [u32; 28] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5];
pub const SD_DECODE: [u64; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
pub const SD_BITS: [u32; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

/// The error of a Python `IndexError` for a list.
pub fn index_error() -> RarError {
    RarError::Other("list index out of range".into())
}

/// The state that all engines have.
pub struct Base {
    pub inp: BitInput,
    pub dest_size: Option<u128>,
    pub win_size: usize,
    pub win_mask: usize,
    pub window: Vec<u8>,
    pub solid: bool,
    pub old_dist: [u64; 4],
    pub last_length: u64,
    pub unp_ptr: usize,
    pub wr_ptr: usize,
    pub written: u128,
    pub output: Vec<u8>,
}

/// Allocates a zeroed buffer; Python raises a `MemoryError` where this fails.
pub fn allocate(size: usize) -> R<Vec<u8>> {
    let mut buffer: Vec<u8> = Vec::new();
    if buffer.try_reserve_exact(size).is_err() {
        return Err(RarError::Memory);
    }
    drop(buffer);
    Ok(vec![0u8; size])
}

impl Base {
    pub fn new(data: Vec<u8>, dest_size: Option<u128>, win_size: usize, solid: bool) -> R<Base> {
        Ok(Base {
            inp: BitInput::new(data),
            dest_size,
            win_size,
            win_mask: win_size.wrapping_sub(1),
            window: allocate(win_size)?,
            solid,
            old_dist: [0; 4],
            last_length: 0,
            unp_ptr: 0,
            wr_ptr: 0,
            written: 0,
            output: Vec::new(),
        })
    }

    pub fn insert_old_dist(&mut self, distance: u64) {
        self.old_dist[3] = self.old_dist[2];
        self.old_dist[2] = self.old_dist[1];
        self.old_dist[1] = self.old_dist[0];
        self.old_dist[0] = distance;
    }

    /// The number of bytes in the window that are not written yet.
    pub fn pending(&self) -> usize {
        self.unp_ptr.wrapping_sub(self.wr_ptr) & self.win_mask
    }

    /// Appends decompressed data to the output, which ends at the size of the file. Every byte
    /// counts as written, including those beyond that size.
    pub fn write_data(&mut self, data: &[u8]) {
        write_data(&mut self.output, &mut self.written, self.dest_size, data);
    }

    pub fn ended_short(&self, pending: usize) -> bool {
        match self.dest_size {
            Some(size) => self.written + (pending as u128) < size,
            None => false,
        }
    }

    pub fn ended_early(&self, pending: usize) -> bool {
        self.dest_size.is_none() || self.ended_short(pending)
    }

    pub fn known_size(&self, algorithm: &str) -> R<u128> {
        self.dest_size.ok_or_else(|| RarError::Corrupt {
            message: format!("The {} algorithm has no end marker for a file of unknown size.", algorithm),
            partial: None,
            entry: None,
        })
    }

    pub fn overran(&self) -> bool {
        match self.dest_size {
            Some(size) => self.written > size,
            None => false,
        }
    }

    pub fn write_area(&mut self, start: usize, end: usize) {
        let Base { window, output, written, dest_size, win_size, .. } = self;
        if end < start {
            write_data(output, written, *dest_size, &window[start..*win_size]);
            write_data(output, written, *dest_size, &window[..end]);
        } else if end > start {
            write_data(output, written, *dest_size, &window[start..end]);
        }
    }

    /// `RarUnpacker._write_buf`, for the engines without filters.
    pub fn write_buf(&mut self) {
        let (start, end) = (self.wr_ptr, self.unp_ptr);
        self.write_area(start, end);
        self.wr_ptr = self.unp_ptr;
    }

    pub fn init_solid(&mut self, data: Vec<u8>, dest_size: Option<u128>) {
        self.inp.load(data);
        self.dest_size = dest_size;
        self.output = Vec::new();
        self.written = 0;
        self.solid = true;
    }

    #[inline]
    pub fn put(&mut self, byte: u8) {
        self.window[self.unp_ptr] = byte;
        self.unp_ptr = (self.unp_ptr + 1) & self.win_mask;
    }
}

fn write_data(output: &mut Vec<u8>, total: &mut u128, dest_size: Option<u128>, data: &[u8]) {
    let written = *total;
    *total = written + data.len() as u128;
    let mut data = data;
    if let Some(size) = dest_size {
        if written >= size {
            return;
        }
        if *total > size {
            data = &data[..(size - written) as usize];
        }
    }
    output.extend_from_slice(data);
}

/// What an engine does differently from the others.
pub trait Unpacker {
    fn base(&mut self) -> &mut Base;

    /// Writes the decoded part of the window to the output, through the filters if there are any.
    fn write_buf(&mut self);

    /// An error that `write_buf` ran into, which the engine raises in place of anything else.
    fn take_error(&mut self) -> Option<RarError> {
        None
    }

    /// `_raise_corrupt`: the error that carries the output that was decoded so far.
    fn corrupt(&mut self, message: impl Into<String>) -> RarError {
        self.write_buf();
        if let Some(error) = self.take_error() {
            return error;
        }
        RarError::Corrupt { message: message.into(), partial: Some(self.base().output.clone()), entry: None }
    }

    fn check_distance(&mut self, distance: u64) -> R<()> {
        if distance == 0 {
            return Err(self.corrupt("LZ back-reference distance is zero."));
        }
        if distance > self.base().win_size as u64 {
            return Err(self.corrupt(format!("LZ back-reference distance {} exceeds the window size.", distance)));
        }
        let base = self.base();
        if !base.solid {
            let produced = base.written + base.pending() as u128;
            if distance as u128 > produced {
                return Err(self.corrupt(format!("LZ back-reference distance {} exceeds the decoded size.", distance)));
            }
        }
        Ok(())
    }

    /// Copies a match. The reference copies in slices where the match does not cross the end of
    /// the window, with the same result as this copy byte by byte.
    fn copy_string(&mut self, length: u64, distance: u64) -> R<()> {
        if length == 0 {
            return Ok(());
        }
        self.check_distance(distance)?;
        let base = self.base();
        let mask = base.win_mask;
        let mut dst = base.unp_ptr;
        let mut src = dst.wrapping_sub(distance as usize) & mask;
        let window = &mut base.window[..];
        for _ in 0..length {
            window[dst] = window[src];
            src = (src + 1) & mask;
            dst = (dst + 1) & mask;
        }
        base.unp_ptr = dst;
        Ok(())
    }
}

pub const MAX_QUICK_DECODE_BITS: u32 = 10;
pub const LARGEST_TABLE_SIZE: usize = 306;

/// A Huffman decoding table.
pub struct DecodeTable {
    pub max_num: usize,
    pub decode_len: [u64; 16],
    pub decode_pos: [u64; 16],
    pub quick_bits: u32,
    pub quick_len: Vec<u8>,
    pub quick_num: Vec<u16>,
    pub decode_num: Vec<u16>,
}

impl Default for DecodeTable {
    fn default() -> DecodeTable {
        DecodeTable {
            max_num: 0,
            decode_len: [0; 16],
            decode_pos: [0; 16],
            quick_bits: 0,
            quick_len: vec![0; 1 << MAX_QUICK_DECODE_BITS],
            quick_num: vec![0; 1 << MAX_QUICK_DECODE_BITS],
            decode_num: vec![0; LARGEST_TABLE_SIZE],
        }
    }
}

/// Builds the decoding table for the given bit lengths of `size` symbols.
pub fn make_decode_tables(length_table: &[u8], dec: &mut DecodeTable, size: usize) {
    dec.max_num = size;
    let mut length_count = [0u64; 16];
    for length in &length_table[..size] {
        length_count[(length & 0xF) as usize] += 1;
    }
    length_count[0] = 0;
    for number in &mut dec.decode_num[..size] {
        *number = 0;
    }
    dec.decode_pos[0] = 0;
    dec.decode_len[0] = 0;
    let mut upper_limit: u64 = 0;
    for i in 1..16 {
        upper_limit += length_count[i];
        let left_aligned = upper_limit << (16 - i);
        upper_limit *= 2;
        dec.decode_len[i] = left_aligned;
        dec.decode_pos[i] = dec.decode_pos[i - 1] + length_count[i - 1];
    }
    let mut copy_decode_pos = dec.decode_pos;
    for (i, length) in length_table[..size].iter().enumerate() {
        let cur_bit_length = (length & 0xF) as usize;
        if cur_bit_length != 0 {
            let last_pos = copy_decode_pos[cur_bit_length] as usize;
            if last_pos < size {
                dec.decode_num[last_pos] = i as u16;
            }
            copy_decode_pos[cur_bit_length] += 1;
        }
    }
    dec.quick_bits = if size == 306 || size == 298 || size == 299 { MAX_QUICK_DECODE_BITS } else { MAX_QUICK_DECODE_BITS - 3 };
    let quick_data_size = 1usize << dec.quick_bits;
    let mut cur_bit_length = 1usize;
    for code in 0..quick_data_size {
        let bit_field = (code as u64) << (16 - dec.quick_bits);
        while cur_bit_length < 16 && bit_field >= dec.decode_len[cur_bit_length] {
            cur_bit_length += 1;
        }
        dec.quick_len[code] = cur_bit_length as u8;
        // The lengths never decrease, so the difference is not negative.
        let dist = bit_field.wrapping_sub(dec.decode_len[cur_bit_length - 1]) >> (16 - cur_bit_length);
        let pos = if cur_bit_length < 16 { dec.decode_pos[cur_bit_length] + dist } else { 0 };
        dec.quick_num[code] = if (pos as usize) < size { dec.decode_num[pos as usize] } else { 0 };
    }
}

/// Decodes a Huffman symbol.
#[inline]
pub fn decode_number(inp: &mut BitInput, dec: &DecodeTable) -> usize {
    let bit_field = (inp.getbits() & 0xFFFE) as u64;
    if bit_field < dec.decode_len[dec.quick_bits as usize] {
        let code = (bit_field >> (16 - dec.quick_bits)) as usize;
        inp.addbits(dec.quick_len[code] as u32);
        return dec.quick_num[code] as usize;
    }
    let mut bits = 15usize;
    for i in dec.quick_bits as usize + 1..15 {
        if bit_field < dec.decode_len[i] {
            bits = i;
            break;
        }
    }
    inp.addbits(bits as u32);
    let dist = bit_field.wrapping_sub(dec.decode_len[bits - 1]) >> (16 - bits);
    let mut pos = (dec.decode_pos[bits] + dist) as usize;
    if pos >= dec.max_num {
        pos = 0;
    }
    dec.decode_num[pos] as usize
}
