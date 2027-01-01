//! Decompression of LZFSE streams, including their LZVN blocks.
//!
//! A port of `refinery.lib.fast.lzfse` and `refinery.lib.fast.lzfse_header`. The reference
//! implementation exists twice, as Python code and as a compiled module; they decode the same
//! streams and reject the same streams, but the compiled module, which is the one that the
//! reference normally runs, reports every defect inside of a block with the same message. This
//! port reports what the compiled module reports.

use crate::error::{Error, Result};

const LITERALS_PER_BLOCK: usize = 40000;
const MATCHES_PER_BLOCK: usize = 10000;

const L_SYMBOLS: usize = 20;
const M_SYMBOLS: usize = 20;
const D_SYMBOLS: usize = 64;
const LITERAL_SYMBOLS: usize = 256;
const L_STATES: usize = 64;
const M_STATES: usize = 64;
const D_STATES: usize = 256;
const LITERAL_STATES: usize = 1024;
const FREQ_COUNT: usize = L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LITERAL_SYMBOLS;

const LONGEST_LZFSE_MATCH: u64 = 2359;
const LONGEST_LZVN_MATCH: u64 = 271;

const V2_FIXED_SIZE: usize = 32;
/// The size of `struct.Struct('<6Ii4HiHHH360H2x')`.
const V1_FIELDS_SIZE: usize = 768;

const L_EXTRA_BITS: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const L_BASE_VALUE: [u32; 20] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60];

const M_EXTRA_BITS: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const M_BASE_VALUE: [u32; 20] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312];

#[rustfmt::skip]
const D_EXTRA_BITS: [u8; 64] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
    4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
    8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11,
    12, 12, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15,
];
#[rustfmt::skip]
const D_BASE_VALUE: [u32; 64] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52,
    60, 76, 92, 108, 124, 156, 188, 220, 252, 316, 380, 444, 508, 636, 764, 892,
    1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092, 5116, 6140, 7164,
    8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956,
    49148, 57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

const LZVN_EOS: u8 = 0;
const LZVN_NOP: u8 = 1;
const LZVN_UDEF: u8 = 2;
const LZVN_SML_D: u8 = 3;
const LZVN_MED_D: u8 = 4;
const LZVN_LRG_D: u8 = 5;
const LZVN_SML_L: u8 = 7;
const LZVN_LRG_L: u8 = 8;
const LZVN_SML_M: u8 = 9;
const LZVN_LRG_M: u8 = 10;

#[rustfmt::skip]
const LZVN_OPC_TABLE: [u8; 256] = [
    3, 3, 3, 3, 3, 3, 0, 5, 3, 3, 3, 3, 3, 3, 1, 5,
    3, 3, 3, 3, 3, 3, 1, 5, 3, 3, 3, 3, 3, 3, 2, 5,
    3, 3, 3, 3, 3, 3, 2, 5, 3, 3, 3, 3, 3, 3, 2, 5,
    3, 3, 3, 3, 3, 3, 2, 5, 3, 3, 3, 3, 3, 3, 2, 5,
    3, 3, 3, 3, 3, 3, 6, 5, 3, 3, 3, 3, 3, 3, 6, 5,
    3, 3, 3, 3, 3, 3, 6, 5, 3, 3, 3, 3, 3, 3, 6, 5,
    3, 3, 3, 3, 3, 3, 6, 5, 3, 3, 3, 3, 3, 3, 6, 5,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    3, 3, 3, 3, 3, 3, 6, 5, 3, 3, 3, 3, 3, 3, 6, 5,
    3, 3, 3, 3, 3, 3, 6, 5, 3, 3, 3, 3, 3, 3, 6, 5,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    3, 3, 3, 3, 3, 3, 6, 5, 3, 3, 3, 3, 3, 3, 6, 5,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    8, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    10, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
];
const LZVN_INSTRUCTION_SIZE: [usize; 11] = [1, 1, 1, 2, 3, 3, 1, 1, 2, 1, 2];

#[rustfmt::skip]
const FREQ_NBITS_TABLE: [u32; 32] = [
    2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14,
    2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14,
];
#[rustfmt::skip]
const FREQ_VALUE_TABLE: [u16; 32] = [
    0, 2, 1, 4, 0, 3, 1, 0, 0, 2, 1, 5, 0, 3, 1, 0,
    0, 2, 1, 6, 0, 3, 1, 0, 0, 2, 1, 7, 0, 3, 1, 0,
];

// ---------------------------------------------------------------------------------------------
// block headers
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    End,
    Raw,
    V1,
    V2,
    Lzvn,
}

/// `BlockHeader`: the offsets are offsets into the stream.
struct Header {
    kind: Kind,
    end: usize,
    raw_size: usize,
    payload: usize,
    freq_table: usize,
    literal_payload_size: usize,
    lmd_payload_size: usize,
    n_literals: usize,
    n_matches: usize,
    literal_bits: i32,
    literal_states: [u16; 4],
    lmd_bits: i32,
    l_state: u16,
    m_state: u16,
    d_state: u16,
    freqs: Vec<u16>,
}

fn u32_at(data: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
}

fn u16_at(data: &[u8], pos: usize) -> u16 {
    u16::from_le_bytes([data[pos], data[pos + 1]])
}

fn u64_at(data: &[u8], pos: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&data[pos..pos + 8]);
    u64::from_le_bytes(bytes)
}

/// `read_block_header`: the header of the block at the given offset.
fn read_block_header(data: &[u8], pos: usize) -> std::result::Result<Header, String> {
    if pos + 4 > data.len() {
        return Err("the input ends before the end-of-stream block".into());
    }
    let magic = u32_at(data, pos);
    let kind = match magic {
        0x24787662 => Kind::End,
        0x2D787662 => Kind::Raw,
        0x31787662 => Kind::V1,
        0x32787662 => Kind::V2,
        0x6E787662 => Kind::Lzvn,
        _ => return Err(format!("unknown LZFSE block magic: 0x{:08X}", magic)),
    };
    let body = pos + 4;
    let mut header = Header {
        kind,
        end: body,
        raw_size: 0,
        payload: 0,
        freq_table: 0,
        literal_payload_size: 0,
        lmd_payload_size: 0,
        n_literals: 0,
        n_matches: 0,
        literal_bits: 0,
        literal_states: [0; 4],
        lmd_bits: 0,
        l_state: 0,
        m_state: 0,
        d_state: 0,
        freqs: Vec::new(),
    };
    let fields = |size: usize| -> std::result::Result<(), String> {
        if body + size > data.len() {
            return Err(format!("the header of the LZFSE block at offset {} is cut off", pos));
        }
        Ok(())
    };
    match kind {
        Kind::End => return Ok(header),
        Kind::Raw => {
            fields(4)?;
            header.raw_size = u32_at(data, body) as usize;
            header.payload = body + 4;
            header.end = header.payload + header.raw_size;
        }
        Kind::Lzvn => {
            fields(8)?;
            header.raw_size = u32_at(data, body) as usize;
            let size = u32_at(data, body + 4) as usize;
            header.payload = body + 8;
            header.end = header.payload + size;
        }
        Kind::V1 => {
            fields(V1_FIELDS_SIZE)?;
            header.raw_size = u32_at(data, body) as usize;
            let size = u32_at(data, body + 4) as usize;
            header.n_literals = u32_at(data, body + 8) as usize;
            header.n_matches = u32_at(data, body + 12) as usize;
            header.literal_payload_size = u32_at(data, body + 16) as usize;
            header.lmd_payload_size = u32_at(data, body + 20) as usize;
            if header.literal_payload_size + header.lmd_payload_size > size {
                return Err(format!("the payloads of the LZFSE block at offset {} exceed the block", pos));
            }
            header.literal_bits = u32_at(data, body + 24) as i32;
            for (k, state) in header.literal_states.iter_mut().enumerate() {
                *state = u16_at(data, body + 28 + 2 * k);
            }
            header.lmd_bits = u32_at(data, body + 36) as i32;
            header.l_state = u16_at(data, body + 40);
            header.m_state = u16_at(data, body + 42);
            header.d_state = u16_at(data, body + 44);
            header.freqs = (0..FREQ_COUNT).map(|k| u16_at(data, body + 46 + 2 * k)).collect();
            header.payload = body + V1_FIELDS_SIZE;
            header.end = header.payload + size;
        }
        Kind::V2 => {
            fields(28)?;
            header.raw_size = u32_at(data, body) as usize;
            let v0 = u64_at(data, body + 4);
            let v1 = u64_at(data, body + 12);
            let v2 = u64_at(data, body + 20);
            let header_size = (v2 & 0xFFFF_FFFF) as usize;
            if header_size <= V2_FIXED_SIZE {
                return Err(format!("the LZFSE block at offset {} has no frequency table", pos));
            }
            header.payload = pos + header_size;
            header.literal_payload_size = ((v0 >> 20) & 0xFFFFF) as usize;
            header.lmd_payload_size = ((v1 >> 40) & 0xFFFFF) as usize;
            header.end = header.payload + header.literal_payload_size + header.lmd_payload_size;
            header.freq_table = pos + V2_FIXED_SIZE;
            header.n_literals = (v0 & 0xFFFFF) as usize;
            header.n_matches = ((v0 >> 40) & 0xFFFFF) as usize;
            header.literal_bits = ((v0 >> 60) & 7) as i32 - 7;
            header.literal_states = [
                (v1 & 0x3FF) as u16,
                ((v1 >> 10) & 0x3FF) as u16,
                ((v1 >> 20) & 0x3FF) as u16,
                ((v1 >> 30) & 0x3FF) as u16,
            ];
            header.lmd_bits = ((v1 >> 60) & 7) as i32 - 7;
            header.l_state = ((v2 >> 32) & 0x3FF) as u16;
            header.m_state = ((v2 >> 42) & 0x3FF) as u16;
            header.d_state = ((v2 >> 52) & 0x3FF) as u16;
        }
    }
    if header.end > data.len() {
        return Err(format!("the LZFSE block at offset {} ends after the end of the input", pos));
    }
    let lzfse = matches!(kind, Kind::V1 | Kind::V2);
    if lzfse {
        let in_range = header.n_literals <= LITERALS_PER_BLOCK
            && header.n_literals % 4 == 0
            && header.n_matches <= MATCHES_PER_BLOCK
            && header.literal_states.iter().all(|s| (*s as usize) < LITERAL_STATES)
            && (header.l_state as usize) < L_STATES
            && (header.m_state as usize) < M_STATES
            && (header.d_state as usize) < D_STATES
            && (-7..=0).contains(&header.literal_bits)
            && (-7..=0).contains(&header.lmd_bits);
        if !in_range {
            return Err(format!("the LZFSE block at offset {} has an invalid header", pos));
        }
    }
    // `_most_output`: no LZVN instruction produces more output per payload byte than a match of
    // the longest length, which takes two bytes.
    let most = match kind {
        Kind::Raw => header.raw_size as u64,
        Kind::Lzvn => (header.end - header.payload + 1) as u64 / 2 * LONGEST_LZVN_MATCH,
        _ => header.n_literals as u64 + header.n_matches as u64 * LONGEST_LZFSE_MATCH,
    };
    if header.raw_size as u64 > most {
        return Err(format!("the LZFSE block at offset {} claims more output than it can produce", pos));
    }
    Ok(header)
}

// ---------------------------------------------------------------------------------------------
// the bit stream of the entropy coder, which is read backwards
// ---------------------------------------------------------------------------------------------

struct FseIn<'a> {
    buf: &'a [u8],
    pos: i64,
    accum: u64,
    accum_nbits: i32,
    start: i64,
    end: i64,
}

impl<'a> FseIn<'a> {
    /// Reads 8 bytes at the position of the stream as a little-endian integer; bytes outside
    /// of the payload of the stream read as zero.
    fn load(&self) -> u64 {
        let lo = self.pos.max(self.start);
        let hi = (self.pos + 8).min(self.end);
        let mut result = 0u64;
        let mut i = lo;
        while i < hi {
            result |= (self.buf[i as usize] as u64) << (8 * (i - self.pos));
            i += 1;
        }
        result
    }

    fn new(buf: &'a [u8], start: usize, end: usize, nbits: i32) -> Option<FseIn<'a>> {
        let mut st = FseIn { buf, pos: 0, accum: 0, accum_nbits: 0, start: start as i64, end: end as i64 };
        if nbits != 0 {
            st.pos = st.end - 8;
            st.accum = st.load();
            st.accum_nbits = nbits + 64;
        } else {
            st.pos = st.end - 7;
            st.accum = st.load() & 0x00FF_FFFF_FFFF_FFFF;
            st.accum_nbits = 56;
        }
        // The unused bits of the stream have to be zero.
        if st.accum >> st.accum_nbits != 0 {
            return None;
        }
        Some(st)
    }

    /// The number of payload bits that were not consumed yet; negative when bits from before
    /// the start of the payload were consumed.
    fn remaining(&self) -> i64 {
        self.accum_nbits as i64 + 8 * (self.pos - self.start)
    }

    fn flush(&mut self) -> Option<()> {
        let nbits = (63 - self.accum_nbits) & !7;
        if self.remaining() < 0 {
            return None;
        }
        if nbits > 0 {
            self.pos -= (nbits >> 3) as i64;
            self.accum = (self.accum << nbits) | (self.load() & ((1u64 << nbits) - 1));
            self.accum_nbits += nbits;
        }
        Some(())
    }

    fn pull(&mut self, n: u32) -> u32 {
        self.accum_nbits -= n as i32;
        let result = (self.accum >> self.accum_nbits) as u32;
        self.accum &= (1u64 << self.accum_nbits) - 1;
        result
    }
}

// ---------------------------------------------------------------------------------------------
// decoder tables
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct LiteralEntry {
    k: u8,
    symbol: u8,
    delta: i32,
}

#[derive(Clone, Copy, Default)]
struct ValueEntry {
    total_bits: u8,
    value_bits: u8,
    delta: i32,
    vbase: u32,
}

/// Calls `entry(symbol, bits, delta)` for the states of a decoder table in their order. The
/// frequencies have to sum to the number of states.
fn fse_table(nstates: usize, freq: &[u16], mut entry: impl FnMut(usize, i32, i32)) {
    let n_clz = (nstates as u32).leading_zeros() as i32;
    for (symbol, f) in freq.iter().enumerate() {
        let f = *f as i32;
        if f == 0 {
            continue;
        }
        let k = (f as u32).leading_zeros() as i32 - n_clz;
        let j0 = ((2 * nstates as i32) >> k) - f;
        for j in 0..f {
            if j < j0 {
                entry(symbol, k, ((f + j) << k) - nstates as i32);
            } else {
                entry(symbol, k - 1, (j - j0) << (k - 1));
            }
        }
    }
}

fn literal_table(freq: &[u16]) -> Vec<LiteralEntry> {
    let mut table = Vec::with_capacity(LITERAL_STATES);
    fse_table(LITERAL_STATES, freq, |symbol, bits, delta| {
        table.push(LiteralEntry { k: bits as u8, symbol: symbol as u8, delta });
    });
    table
}

fn value_table(nstates: usize, freq: &[u16], vbits: &[u8], vbase: &[u32]) -> Vec<ValueEntry> {
    let mut table = Vec::with_capacity(nstates);
    fse_table(nstates, freq, |symbol, bits, delta| {
        table.push(ValueEntry {
            total_bits: bits as u8 + vbits[symbol],
            value_bits: vbits[symbol],
            delta,
            vbase: vbase[symbol],
        });
    });
    table
}

/// Decodes the compressed frequency table of a V2 header, which must consume the bytes from
/// `pos` to `end`.
fn decode_v2_freq_table(buf: &[u8], mut pos: usize, end: usize) -> Option<Vec<u16>> {
    let mut accum = 0u32;
    let mut accum_nbits = 0u32;
    let mut freqs = Vec::with_capacity(FREQ_COUNT);
    for _ in 0..FREQ_COUNT {
        while accum_nbits < 14 && pos < end {
            accum |= (buf[pos] as u32) << accum_nbits;
            pos += 1;
            accum_nbits += 8;
        }
        let lookup = (accum & 0x1F) as usize;
        let nbits = FREQ_NBITS_TABLE[lookup];
        if nbits > accum_nbits {
            return None;
        }
        freqs.push(match nbits {
            8 => 8 + ((accum >> 4) & 0xF) as u16,
            14 => 24 + ((accum >> 4) & 0x3FF) as u16,
            _ => FREQ_VALUE_TABLE[lookup],
        });
        accum >>= nbits;
        accum_nbits -= nbits;
    }
    if pos < end || accum_nbits >= 8 {
        return None;
    }
    Some(freqs)
}

// ---------------------------------------------------------------------------------------------
// block decoders; they append to the output and return `None` for a block that is corrupt
// ---------------------------------------------------------------------------------------------

/// Appends `length` bytes that repeat the output from `distance` bytes before its end.
fn copy_match(output: &mut Vec<u8>, distance: usize, length: usize) {
    let start = output.len() - distance;
    if distance >= length {
        output.extend_from_within(start..start + length);
    } else {
        for k in start..start + length {
            let byte = output[k];
            output.push(byte);
        }
    }
}

fn decode_lzfse_block(buf: &[u8], header: &Header, output: &mut Vec<u8>) -> Option<()> {
    let decoded;
    let freqs: &[u16] = if header.kind == Kind::V2 {
        decoded = decode_v2_freq_table(buf, header.freq_table, header.payload)?;
        &decoded
    } else {
        &header.freqs
    };
    let (l_freq, rest) = freqs.split_at(L_SYMBOLS);
    let (m_freq, rest) = rest.split_at(M_SYMBOLS);
    let (d_freq, literal_freq) = rest.split_at(D_SYMBOLS);
    let sum = |freq: &[u16]| freq.iter().map(|f| *f as usize).sum::<usize>();
    if sum(l_freq) != L_STATES
        || sum(m_freq) != M_STATES
        || sum(d_freq) != D_STATES
        || sum(literal_freq) != LITERAL_STATES
    {
        return None;
    }
    let lit_table = literal_table(literal_freq);
    let l_table = value_table(L_STATES, l_freq, &L_EXTRA_BITS, &L_BASE_VALUE);
    let m_table = value_table(M_STATES, m_freq, &M_EXTRA_BITS, &M_BASE_VALUE);
    let d_table = value_table(D_STATES, d_freq, &D_EXTRA_BITS, &D_BASE_VALUE);

    let payload = header.payload;
    let lmd_payload = payload + header.literal_payload_size;
    let n_literals = header.n_literals;

    let mut lit_stream = FseIn::new(buf, payload, lmd_payload, header.literal_bits)?;
    let mut literals = vec![0u8; n_literals];
    let mut states = header.literal_states.map(|s| s as i32);
    let mut i = 0;
    while i + 3 < n_literals {
        lit_stream.flush()?;
        for (k, state) in states.iter_mut().enumerate() {
            let entry = lit_table.get(*state as usize)?;
            literals[i + k] = entry.symbol;
            *state = entry.delta + lit_stream.pull(entry.k as u32) as i32;
        }
        i += 4;
    }
    if lit_stream.remaining() != 0 {
        return None;
    }

    let mut lmd_stream = FseIn::new(buf, lmd_payload, lmd_payload + header.lmd_payload_size, header.lmd_bits)?;
    let mut l_state = header.l_state as i32;
    let mut m_state = header.m_state as i32;
    let mut d_state = header.d_state as i32;
    let mut lit_pos = 0usize;
    let mut prev_d: i64 = -1;
    let block_start = output.len();
    let raw_size = header.raw_size;

    fn step(stream: &mut FseIn, table: &[ValueEntry], state: &mut i32) -> Option<u32> {
        let entry = table.get(*state as usize)?;
        let bits = stream.pull(entry.total_bits as u32);
        *state = entry.delta + (bits >> entry.value_bits) as i32;
        Some(if entry.value_bits != 0 { entry.vbase + (bits & ((1u32 << entry.value_bits) - 1)) } else { entry.vbase })
    }

    for _ in 0..header.n_matches {
        lmd_stream.flush()?;
        let l_value = step(&mut lmd_stream, &l_table, &mut l_state)? as usize;
        let m_value = step(&mut lmd_stream, &m_table, &mut m_state)? as usize;
        let mut d_value = step(&mut lmd_stream, &d_table, &mut d_state)? as i64;
        if d_value == 0 {
            d_value = prev_d;
        } else {
            prev_d = d_value;
        }
        let written = output.len() - block_start;
        if lit_pos + l_value > n_literals || written + l_value + m_value > raw_size {
            return None;
        }
        if m_value > 0 && (d_value <= 0 || d_value as usize > output.len() + l_value) {
            return None;
        }
        if l_value > 0 {
            output.extend_from_slice(&literals[lit_pos..lit_pos + l_value]);
            lit_pos += l_value;
        }
        if m_value > 0 {
            copy_match(output, d_value as usize, m_value);
        }
    }
    // The match stream ends with eight bytes of zero padding.
    if lmd_stream.remaining() != 64 {
        return None;
    }
    if buf.get(lmd_payload..lmd_payload + 8)?.iter().any(|b| *b != 0) {
        return None;
    }
    if output.len() - block_start != raw_size {
        return None;
    }
    Some(())
}

/// Decodes the LZVN payload of a block up to its end-of-stream instruction, which must append
/// exactly `n_raw_bytes` bytes to the output.
fn lzvn_decode(src: &[u8], mut src_pos: usize, src_end: usize, n_raw_bytes: usize, output: &mut Vec<u8>) -> Option<()> {
    let dst_end = output.len() + n_raw_bytes;
    let mut distance = 0usize;
    loop {
        if src_pos >= src_end {
            return None;
        }
        let opc = src[src_pos] as usize;
        let kind = LZVN_OPC_TABLE[opc];
        if kind == LZVN_EOS {
            break;
        }
        if kind == LZVN_NOP {
            src_pos += 1;
            continue;
        }
        let size = LZVN_INSTRUCTION_SIZE[kind as usize];
        if kind == LZVN_UDEF || src_pos + size > src_end {
            return None;
        }
        let mut literal = opc >> 6;
        let mut matched = ((opc >> 3) & 7) + 3;
        match kind {
            LZVN_SML_D => distance = ((opc & 7) << 8) | src[src_pos + 1] as usize,
            LZVN_MED_D => {
                literal = (opc >> 3) & 3;
                matched = (((opc & 7) << 2) | (src[src_pos + 1] as usize & 3)) + 3;
                distance = (src[src_pos + 1] as usize >> 2) | ((src[src_pos + 2] as usize) << 6);
            }
            LZVN_LRG_D => distance = src[src_pos + 1] as usize | ((src[src_pos + 2] as usize) << 8),
            LZVN_SML_L => (literal, matched) = (opc & 0x0F, 0),
            LZVN_LRG_L => (literal, matched) = (src[src_pos + 1] as usize + 16, 0),
            LZVN_SML_M => (literal, matched) = (0, opc & 0x0F),
            LZVN_LRG_M => (literal, matched) = (0, src[src_pos + 1] as usize + 16),
            // An instruction that repeats the previous distance.
            _ => {}
        }
        src_pos += size;
        if output.len() + literal + matched > dst_end {
            return None;
        }
        if literal > 0 {
            if src_pos + literal > src_end {
                return None;
            }
            output.extend_from_slice(&src[src_pos..src_pos + literal]);
            src_pos += literal;
        }
        if matched > 0 {
            if distance == 0 || distance > output.len() {
                return None;
            }
            copy_match(output, distance, matched);
        }
    }
    if output.len() != dst_end {
        return None;
    }
    Some(())
}

/// Decompresses an LZFSE stream, which ends with an end-of-stream block: `lzfse_decompress`.
/// Input that ends before that block, or that cannot be decoded after some output, fails with
/// `Error::Partial` and the output of the blocks that were decoded.
pub fn lzfse_decompress(src: &[u8]) -> Result<Vec<u8>> {
    if src.is_empty() {
        // The compiled module of the reference takes the address of the first byte.
        return Err(Error::Index("Out of bounds on buffer access (axis 0)".into()));
    }
    let mut output = Vec::new();
    let mut pos = 0usize;
    let failure = loop {
        let header = match read_block_header(src, pos) {
            Ok(header) => header,
            Err(message) => break message,
        };
        let decoded = output.len();
        let done = match header.kind {
            Kind::End => return Ok(output),
            Kind::Raw => {
                output.extend_from_slice(&src[header.payload..header.end]);
                Some(())
            }
            Kind::Lzvn => lzvn_decode(src, header.payload, header.end, header.raw_size, &mut output),
            Kind::V1 | Kind::V2 => decode_lzfse_block(src, &header, &mut output),
        };
        if done.is_none() {
            output.truncate(decoded);
            break format!("the LZFSE block at offset {} is corrupt", pos);
        }
        pos = header.end;
    };
    if output.is_empty() {
        return Err(Error::Value(failure));
    }
    Err(Error::Partial {
        message: format!("Decoding failed after {} bytes: {}", output.len(), failure),
        partial: output,
    })
}
