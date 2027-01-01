//! The Quantum decoder of CAB folders: a port of `refinery.lib.seven.quantum`.

use crate::error::{Error, Result};

const UPDATE_STEP: i64 = 8;
const FREQ_SUM_MAX: i64 = 3800;
const REORDER_COUNT_START: u32 = 4;
const REORDER_COUNT: u32 = 50;

const NUM_LIT_SELECTORS: usize = 4;
const NUM_LIT_SYMBOLS: usize = 64;
const NUM_MATCH_SELECTORS: usize = 3;
const NUM_SELECTORS: usize = NUM_LIT_SELECTORS + NUM_MATCH_SELECTORS;

const NUM_LEN_SYMBOLS: usize = 27;
const MATCH_MIN_LEN: usize = 3;
const NUM_SIMPLE_LEN_SLOTS: usize = 6;
const NUM_LEN_BOUND: usize = NUM_SIMPLE_LEN_SLOTS + MATCH_MIN_LEN + NUM_MATCH_SELECTORS - 1;

const M32: u64 = 0xFFFF_FFFF;

fn truncated() -> Error {
    Error::Value("Quantum block is truncated; the decoder ran past the end of input.".into())
}

struct BitStream<'a> {
    data: &'a [u8],
    pos: usize,
    bits: u64,
    nbits: u32,
}

impl BitStream<'_> {
    fn read(&mut self, count: u32) -> u64 {
        while self.nbits < count {
            let byte = self.data.get(self.pos).copied().unwrap_or(0);
            self.bits = (self.bits << 8) | byte as u64;
            self.pos += 1;
            self.nbits += 8;
        }
        self.nbits -= count;
        let result = (self.bits >> self.nbits) & ((1u64 << count) - 1);
        self.bits &= (1u64 << self.nbits) - 1;
        result
    }

    fn overread(&self) -> bool {
        self.pos > self.data.len()
    }
}

struct RangeDecoder<'a> {
    stream: BitStream<'a>,
    low: u64,
    range: u64,
    code: u64,
}

impl<'a> RangeDecoder<'a> {
    fn new(mut stream: BitStream<'a>) -> RangeDecoder<'a> {
        let code = stream.read(16);
        RangeDecoder { stream, low: 0, range: 0x10000, code }
    }

    fn get_threshold(&self, total: u64) -> u64 {
        ((self.code + 1) * total - 1) / self.range
    }

    fn decode(&mut self, start: u64, end: u64, total: u64) {
        let mut hi = 0u64.wrapping_sub(self.low + end * self.range / total) & M32;
        let offset = start * self.range / total;
        let mut lo = (self.low + offset) & M32;
        let mut code = self.code.wrapping_sub(offset) & M32;
        let mut num_bits = 0u32;
        lo ^= hi;
        while lo & (1 << 15) != 0 {
            lo = (lo << 1) & M32;
            hi = (hi << 1) & M32;
            num_bits += 1;
        }
        lo ^= hi;
        let mut an = lo & hi;
        while an & (1 << 14) != 0 {
            an = (an << 1) & M32;
            lo = (lo << 1) & M32;
            hi = (hi << 1) & M32;
            num_bits += 1;
        }
        self.low = lo;
        self.range = ((!hi).wrapping_sub(lo) & 0xFFFF) + 1;
        if num_bits != 0 {
            code = ((code << num_bits) + self.stream.read(num_bits)) & M32;
        }
        self.code = code;
    }

    fn read_bits(&mut self, count: u32) -> u64 {
        self.stream.read(count)
    }
}

struct Model {
    count: usize,
    reorder_count: u32,
    vals: Vec<usize>,
    freqs: Vec<i64>,
}

impl Model {
    fn new(num_items: usize, start_val: usize) -> Model {
        let mut freqs: Vec<i64> = (0..num_items).map(|i| (num_items - i) as i64).collect();
        freqs.push(0);
        Model {
            count: num_items,
            reorder_count: REORDER_COUNT_START,
            vals: (start_val..start_val + num_items).collect(),
            freqs,
        }
    }

    fn rescale_reorder(&mut self) {
        self.reorder_count = REORDER_COUNT;
        let n = self.count;
        let mut nxt = 0i64;
        for i in (0..n).rev() {
            let cum = self.freqs[i];
            self.freqs[i] = (cum - nxt + 1) >> 1;
            nxt = cum;
        }
        for i in 0..n.saturating_sub(1) {
            for k in i + 1..n {
                if self.freqs[i] < self.freqs[k] {
                    self.freqs.swap(i, k);
                    self.vals.swap(i, k);
                }
            }
        }
        let mut cum = 0i64;
        for i in (0..n).rev() {
            cum += self.freqs[i];
            self.freqs[i] = cum;
        }
    }

    fn rescale_simple(&mut self) {
        let mut nxt = 1i64;
        for i in (0..self.count).rev() {
            let freq = (self.freqs[i] >> 1).max(nxt);
            self.freqs[i] = freq;
            nxt = freq + 1;
        }
    }

    fn decode(&mut self, rc: &mut RangeDecoder) -> usize {
        if self.freqs[0] > FREQ_SUM_MAX {
            self.reorder_count -= 1;
            if self.reorder_count == 0 {
                self.rescale_reorder();
            } else {
                self.rescale_simple();
            }
        }
        let total = self.freqs[0];
        self.freqs[0] = total + UPDATE_STEP;
        let threshold = rc.get_threshold(total as u64) as i64;
        let mut k = 1usize;
        while self.freqs[k] > threshold {
            self.freqs[k] += UPDATE_STEP;
            k += 1;
        }
        k -= 1;
        let result = self.vals[k];
        let start = self.freqs[k + 1];
        let end = self.freqs[k] - UPDATE_STEP;
        rc.decode(start as u64, end as u64, total as u64);
        result
    }
}

struct Models {
    selector: Model,
    literals: Vec<Model>,
    pos_slot: Vec<Model>,
    len_slot: Model,
}

/// The decoder of one CAB folder. Every data block of the folder is passed to `decompress` in
/// order; the first one without history.
pub struct QuantumDecoder {
    num_dict_bits: usize,
    window: Vec<u8>,
    window_pos: usize,
    over_window: bool,
    models: Option<Models>,
}

impl QuantumDecoder {
    pub fn new(num_dict_bits: usize) -> Result<QuantumDecoder> {
        if num_dict_bits > 21 {
            return Err(Error::Value(format!("Invalid Quantum window bits: {}", num_dict_bits)));
        }
        Ok(QuantumDecoder {
            num_dict_bits,
            window: vec![0u8; 1 << num_dict_bits.max(15)],
            window_pos: 0,
            over_window: false,
            models: None,
        })
    }

    fn init_models(&mut self) {
        let ndb = self.num_dict_bits;
        let num_pos_items = if ndb == 0 { 1 } else { ndb << 1 };
        self.models = Some(Models {
            selector: Model::new(NUM_SELECTORS, 0),
            literals: (0..NUM_LIT_SELECTORS).map(|i| Model::new(NUM_LIT_SYMBOLS, i * NUM_LIT_SYMBOLS)).collect(),
            pos_slot: (0..NUM_MATCH_SELECTORS)
                .map(|i| Model::new(num_pos_items.min(24 + i * 6 + ((i + 1) & 2) * 3), 0))
                .collect(),
            len_slot: Model::new(NUM_LEN_SYMBOLS, MATCH_MIN_LEN + NUM_MATCH_SELECTORS - 1),
        });
    }

    pub fn decompress(&mut self, data: &[u8], output_size: usize, keep_history: bool) -> Result<Vec<u8>> {
        if data.len() < 2 {
            return Err(Error::Value("Quantum compressed block too short.".into()));
        }
        if !keep_history {
            self.window_pos = 0;
            self.over_window = false;
            self.init_models();
        }
        let mut rc = RangeDecoder::new(BitStream { data, pos: 0, bits: 0, nbits: 0 });
        let win_size = self.window.len();
        let mut win_pos = self.window_pos;
        if win_pos == win_size {
            win_pos = 0;
            self.window_pos = 0;
            self.over_window = true;
        }
        if output_size > win_size - win_pos {
            return Err(Error::Value("Quantum output would exceed window size.".into()));
        }
        let out_start = win_pos;
        let mut remaining = output_size;
        let over_window = self.over_window;
        let win = &mut self.window;
        let Some(models) = self.models.as_mut() else {
            return Err(Error::Value("Quantum decompressor was not initialized.".into()));
        };
        while remaining > 0 {
            if rc.stream.overread() {
                return Err(truncated());
            }
            let selector = models.selector.decode(&mut rc);
            if selector < NUM_LIT_SELECTORS {
                win[win_pos] = models.literals[selector].decode(&mut rc) as u8;
                win_pos += 1;
                remaining -= 1;
                continue;
            }
            let match_idx = selector - NUM_LIT_SELECTORS;
            let mut length = match_idx + MATCH_MIN_LEN;
            if match_idx == NUM_MATCH_SELECTORS - 1 {
                length = models.len_slot.decode(&mut rc);
                if length >= NUM_LEN_BOUND {
                    length -= NUM_LEN_BOUND - 4;
                    let num_direct = length >> 2;
                    length = ((4 | (length & 3)) << num_direct) - 8 + NUM_LEN_BOUND;
                    if num_direct < 6 {
                        length += rc.read_bits(num_direct as u32) as usize;
                    }
                }
            }
            let mut dist = models.pos_slot[match_idx].decode(&mut rc);
            if dist >= 4 {
                let num_direct = (dist >> 1) - 1;
                dist = ((2 | (dist & 1)) << num_direct) + rc.read_bits(num_direct as u32) as usize;
            }
            if remaining < length {
                return Err(Error::Value("Quantum match length exceeds remaining output.".into()));
            }
            remaining -= length;
            let mut src = win_pos as i64 - dist as i64 - 1;
            if src < 0 {
                if !over_window {
                    return Err(Error::Value("Quantum match offset before start of data.".into()));
                }
                let wrap = (-src) as usize;
                src += win_size as i64;
                if wrap < length {
                    for _ in 0..wrap {
                        win[win_pos] = win[src as usize];
                        win_pos += 1;
                        src += 1;
                    }
                    length -= wrap;
                    src = 0;
                }
            }
            if src < 0 || src as usize + length > win_size {
                return Err(Error::Index("bytearray index out of range".into()));
            }
            let mut src = src as usize;
            for _ in 0..length {
                win[win_pos] = win[src];
                win_pos += 1;
                src += 1;
            }
        }
        if rc.stream.overread() {
            return Err(truncated());
        }
        self.window_pos = win_pos;
        Ok(self.window[out_start..win_pos].to_vec())
    }
}
