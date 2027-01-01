//! A resumable inflater with the state machine of zlib's `inflate.c` (zlib wrapper only).
//!
//! Pillow's decoders feed compressed data piece by piece and ask for a bounded amount of output
//! per call. Whether a corrupt stream is reported as an error, or the image finishes before the
//! decoder reaches the corruption, depends on exactly how far zlib processes the input for a
//! given amount of output space. This port keeps zlib's order of operations: codes that do not
//! produce output (end of block, block headers, the check value) are processed even when the
//! output space is exhausted, while literals and matches stop when it is.

/// Result codes of `inflate`, as in zlib.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    StreamEnd,
    NeedDict,
    DataError,
    BufError,
}

impl Status {
    pub fn is_error(self) -> bool {
        matches!(self, Status::DataError | Status::BufError)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum M {
    Head,
    DictId,
    Dict,
    Type,
    Stored,
    Copy,
    Table,
    LenLens,
    CodeLens,
    Len,
    LenExt,
    Dist,
    DistExt,
    Match,
    Lit,
    Check,
    Done,
    Bad,
}

/// A canonical Huffman code.
#[derive(Clone, Default)]
struct Huff {
    counts: [u16; 16],
    symbols: Vec<u16>,
    empty: bool,
}

impl Huff {
    /// Build like `inflate_table`: over-subscribed sets fail, incomplete sets fail unless they
    /// consist of a single code of length 1 (and `codes` is false).
    fn build(lens: &[u16], codes: bool) -> Result<Huff, ()> {
        let mut counts = [0u16; 16];
        for &l in lens {
            counts[l as usize] += 1;
        }
        let mut max = 15;
        while max >= 1 && counts[max] == 0 {
            max -= 1;
        }
        counts[0] = 0;
        if max == 0 {
            return Ok(Huff { counts, symbols: Vec::new(), empty: true });
        }
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(());
            }
        }
        if left > 0 && (codes || max != 1) {
            return Err(());
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + counts[len];
        }
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        let mut symbols = vec![0u16; total];
        for (sym, &l) in lens.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Huff { counts, symbols, empty: false })
    }
}

/// Decode one symbol if enough bits are available; does not drop the bits. Returns the symbol
/// `u16::MAX` for a code that an incomplete table does not define.
fn peek(code: &Huff, hold: &mut u64, bits: &mut u32, input: &[u8], next: &mut usize) -> Option<(u16, u32)> {
    loop {
        let mut c: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        let total = code.symbols.len() as i32;
        for len in 1..16u32 {
            if len > *bits {
                break;
            }
            c |= ((*hold >> (len - 1)) & 1) as i32;
            let count = code.counts[len as usize] as i32;
            if c - count < first {
                return Some((code.symbols[(index + (c - first)) as usize], len));
            }
            index += count;
            first += count;
            first <<= 1;
            c <<= 1;
            if index >= total || len == 15 {
                return Some((u16::MAX, len));
            }
        }
        if *next >= input.len() {
            return None;
        }
        *hold |= (input[*next] as u64) << *bits;
        *next += 1;
        *bits += 8;
    }
}

const LBASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097,
    6145, 8193, 12289, 16385, 24577,
];
const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/// The state of one zlib stream.
pub struct Inflate {
    mode: M,
    hold: u64,
    bits: u32,
    last: bool,
    length: usize,
    offset: usize,
    extra: u32,
    /// the most recent output (at least the last 32 KiB)
    history: Vec<u8>,
    /// number of bytes produced that `history` no longer holds
    history_base: usize,
    total_out: usize,
    total_in: usize,
    lencode: Huff,
    distcode: Huff,
    ncode: usize,
    nlen: usize,
    ndist: usize,
    have: usize,
    lens: [u16; 320],
    adler: u32,
    raw: bool,
    pub msg: &'static str,
}

impl Default for Inflate {
    fn default() -> Self {
        Self::new()
    }
}

impl Inflate {
    /// A stream with zlib header and trailer (`inflateInit`).
    pub fn new() -> Inflate {
        Inflate {
            mode: M::Head,
            hold: 0,
            bits: 0,
            last: false,
            length: 0,
            offset: 0,
            extra: 0,
            history: Vec::new(),
            history_base: 0,
            total_out: 0,
            total_in: 0,
            lencode: Huff::default(),
            distcode: Huff::default(),
            ncode: 0,
            nlen: 0,
            ndist: 0,
            have: 0,
            lens: [0; 320],
            adler: 1,
            raw: false,
            msg: "",
        }
    }

    /// A raw deflate stream (`inflateInit2` with negative window bits).
    pub fn new_raw() -> Inflate {
        let mut s = Inflate::new();
        s.raw = true;
        s.mode = M::Type;
        s
    }

    pub fn total_out(&self) -> usize {
        self.total_out
    }

    pub fn total_in(&self) -> usize {
        self.total_in
    }

    pub fn finished(&self) -> bool {
        self.mode == M::Done
    }

    fn fixed(&mut self) {
        let mut lens = [0u16; 288];
        for (i, l) in lens.iter_mut().enumerate() {
            *l = match i {
                0..=143 => 8,
                144..=255 => 9,
                256..=279 => 7,
                _ => 8,
            };
        }
        self.lencode = Huff::build(&lens, false).unwrap();
        self.distcode = Huff::build(&[5u16; 32], false).unwrap();
    }

    fn adler_with(&self, data: &[u8]) -> u32 {
        let (mut a, mut b) = (self.adler & 0xffff, self.adler >> 16);
        for &x in data {
            a = (a + x as u32) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }

    fn leave(&mut self, next: usize, out: &[u8], start_out: usize, mut ret: Status) -> (usize, Status) {
        let produced = out.len() - start_out;
        self.adler = self.adler_with(&out[start_out..]);
        self.total_out += produced;
        self.total_in += next;
        if self.history.len() > 1 << 17 {
            let cut = self.history.len() - (1 << 15);
            self.history.drain(..cut);
            self.history_base += cut;
        }
        if next == 0 && produced == 0 && ret == Status::Ok {
            ret = Status::BufError;
        }
        (next, ret)
    }

    /// One call of `inflate(strm, Z_NO_FLUSH)`: consumes from `input` (the number of bytes
    /// consumed is returned) and appends at most `avail_out` bytes to `out`.
    pub fn inflate(&mut self, input: &[u8], out: &mut Vec<u8>, avail_out: usize) -> (usize, Status) {
        let mut next = 0usize;
        let start_out = out.len();
        let mut left = avail_out;
        let in_len = input.len();

        macro_rules! leave {
            ($r:expr) => {
                return self.leave(next, out, start_out, $r)
            };
        }
        macro_rules! needbits {
            ($n:expr) => {
                while self.bits < $n {
                    if next >= in_len {
                        leave!(Status::Ok);
                    }
                    self.hold |= (input[next] as u64) << self.bits;
                    next += 1;
                    self.bits += 8;
                }
            };
        }
        macro_rules! bitsv {
            ($n:expr) => {
                (self.hold & ((1u64 << $n) - 1)) as u32
            };
        }
        macro_rules! dropb {
            ($n:expr) => {{
                let n = $n;
                self.hold >>= n;
                self.bits -= n;
            }};
        }
        macro_rules! bad {
            ($m:expr) => {{
                self.msg = $m;
                self.mode = M::Bad;
                continue;
            }};
        }

        loop {
            match self.mode {
                M::Head => {
                    needbits!(16);
                    let h = bitsv!(16);
                    let b0 = h & 0xff;
                    let b1 = h >> 8;
                    if ((b0 << 8) + b1) % 31 != 0 {
                        bad!("incorrect header check");
                    }
                    if b0 & 0x0f != 8 {
                        bad!("unknown compression method");
                    }
                    dropb!(4);
                    let len = bitsv!(4) + 8;
                    if len > 15 {
                        bad!("invalid window size");
                    }
                    dropb!(12);
                    self.adler = 1;
                    self.mode = if b1 & 0x20 != 0 { M::DictId } else { M::Type };
                }
                M::DictId => {
                    needbits!(32);
                    dropb!(32);
                    self.mode = M::Dict;
                }
                M::Dict => leave!(Status::NeedDict),
                M::Type => {
                    if self.last {
                        dropb!(self.bits & 7);
                        self.mode = if self.raw { M::Done } else { M::Check };
                        continue;
                    }
                    needbits!(3);
                    self.last = bitsv!(1) != 0;
                    dropb!(1);
                    let t = bitsv!(2);
                    dropb!(2);
                    match t {
                        0 => self.mode = M::Stored,
                        1 => {
                            self.fixed();
                            self.mode = M::Len;
                        }
                        2 => self.mode = M::Table,
                        _ => bad!("invalid block type"),
                    }
                }
                M::Stored => {
                    dropb!(self.bits & 7);
                    needbits!(32);
                    let h = bitsv!(32);
                    if (h & 0xffff) != ((h >> 16) ^ 0xffff) {
                        bad!("invalid stored block lengths");
                    }
                    self.length = (h & 0xffff) as usize;
                    dropb!(32);
                    self.mode = M::Copy;
                }
                M::Copy => {
                    if self.length > 0 {
                        let avail = (in_len - next) + (self.bits / 8) as usize;
                        let copy = self.length.min(avail).min(left);
                        if copy == 0 {
                            leave!(Status::Ok);
                        }
                        for _ in 0..copy {
                            let b = if self.bits >= 8 {
                                let b = (self.hold & 0xff) as u8;
                                self.hold >>= 8;
                                self.bits -= 8;
                                b
                            } else {
                                let b = input[next];
                                next += 1;
                                b
                            };
                            out.push(b);
                            self.history.push(b);
                        }
                        left -= copy;
                        self.length -= copy;
                        continue;
                    }
                    self.mode = M::Type;
                }
                M::Table => {
                    needbits!(14);
                    self.nlen = bitsv!(5) as usize + 257;
                    dropb!(5);
                    self.ndist = bitsv!(5) as usize + 1;
                    dropb!(5);
                    self.ncode = bitsv!(4) as usize + 4;
                    dropb!(4);
                    if self.nlen > 286 || self.ndist > 30 {
                        bad!("too many length or distance symbols");
                    }
                    self.have = 0;
                    self.mode = M::LenLens;
                }
                M::LenLens => {
                    while self.have < self.ncode {
                        needbits!(3);
                        self.lens[ORDER[self.have]] = bitsv!(3) as u16;
                        self.have += 1;
                        dropb!(3);
                    }
                    while self.have < 19 {
                        self.lens[ORDER[self.have]] = 0;
                        self.have += 1;
                    }
                    match Huff::build(&self.lens[..19], true) {
                        Ok(h) if !h.empty => self.lencode = h,
                        _ => bad!("invalid code lengths set"),
                    }
                    self.have = 0;
                    self.mode = M::CodeLens;
                }
                M::CodeLens => {
                    let mut failed = None;
                    while self.have < self.nlen + self.ndist {
                        let (sym, len) =
                            match peek(&self.lencode, &mut self.hold, &mut self.bits, input, &mut next) {
                                Some(x) => x,
                                None => leave!(Status::Ok),
                            };
                        if sym < 16 {
                            dropb!(len);
                            self.lens[self.have] = sym;
                            self.have += 1;
                            continue;
                        }
                        let (extra, base) = match sym {
                            16 => (2, 3),
                            17 => (3, 3),
                            _ => (7, 11),
                        };
                        needbits!(len + extra);
                        dropb!(len);
                        let mut value = 0;
                        if sym == 16 {
                            if self.have == 0 {
                                failed = Some("invalid bit length repeat");
                                break;
                            }
                            value = self.lens[self.have - 1];
                        }
                        let copy = base + bitsv!(extra) as usize;
                        dropb!(extra);
                        if self.have + copy > self.nlen + self.ndist {
                            failed = Some("invalid bit length repeat");
                            break;
                        }
                        for _ in 0..copy {
                            self.lens[self.have] = value;
                            self.have += 1;
                        }
                    }
                    if let Some(m) = failed {
                        bad!(m);
                    }
                    if self.lens[256] == 0 {
                        bad!("invalid code -- missing end-of-block");
                    }
                    match Huff::build(&self.lens[..self.nlen], false) {
                        Ok(h) => self.lencode = h,
                        Err(()) => bad!("invalid literal/lengths set"),
                    }
                    match Huff::build(&self.lens[self.nlen..self.nlen + self.ndist], false) {
                        Ok(h) => self.distcode = h,
                        Err(()) => bad!("invalid distances set"),
                    }
                    self.mode = M::Len;
                }
                M::Len => {
                    let (sym, len) = match peek(&self.lencode, &mut self.hold, &mut self.bits, input, &mut next) {
                        Some(x) => x,
                        None => leave!(Status::Ok),
                    };
                    if sym >= 286 {
                        bad!("invalid literal/length code");
                    }
                    dropb!(len);
                    if sym < 256 {
                        self.length = sym as usize;
                        self.mode = M::Lit;
                    } else if sym == 256 {
                        self.mode = M::Type;
                    } else {
                        let i = sym as usize - 257;
                        self.length = LBASE[i] as usize;
                        self.extra = LEXT[i] as u32;
                        self.mode = M::LenExt;
                    }
                }
                M::LenExt => {
                    if self.extra > 0 {
                        needbits!(self.extra);
                        self.length += bitsv!(self.extra) as usize;
                        dropb!(self.extra);
                    }
                    self.mode = M::Dist;
                }
                M::Dist => {
                    if self.distcode.empty {
                        needbits!(1);
                        bad!("invalid distance code");
                    }
                    let (sym, len) = match peek(&self.distcode, &mut self.hold, &mut self.bits, input, &mut next) {
                        Some(x) => x,
                        None => leave!(Status::Ok),
                    };
                    if sym >= 30 {
                        bad!("invalid distance code");
                    }
                    dropb!(len);
                    self.offset = DBASE[sym as usize] as usize;
                    self.extra = DEXT[sym as usize] as u32;
                    self.mode = M::DistExt;
                }
                M::DistExt => {
                    if self.extra > 0 {
                        needbits!(self.extra);
                        self.offset += bitsv!(self.extra) as usize;
                        dropb!(self.extra);
                    }
                    self.mode = M::Match;
                }
                M::Match => {
                    if left == 0 {
                        leave!(Status::Ok);
                    }
                    if self.offset > self.history.len() + self.history_base {
                        bad!("invalid distance too far back");
                    }
                    let copy = self.length.min(left);
                    left -= copy;
                    self.length -= copy;
                    for _ in 0..copy {
                        let b = self.history[self.history.len() - self.offset];
                        self.history.push(b);
                        out.push(b);
                    }
                    if self.length == 0 {
                        self.mode = M::Len;
                    }
                }
                M::Lit => {
                    if left == 0 {
                        leave!(Status::Ok);
                    }
                    let b = self.length as u8;
                    out.push(b);
                    self.history.push(b);
                    left -= 1;
                    self.mode = M::Len;
                }
                M::Check => {
                    needbits!(32);
                    let want = bitsv!(32).swap_bytes();
                    if want != self.adler_with(&out[start_out..]) {
                        bad!("incorrect data check");
                    }
                    dropb!(32);
                    self.mode = M::Done;
                }
                M::Done => leave!(Status::StreamEnd),
                M::Bad => leave!(Status::DataError),
            }
        }
    }
}

/// Decompress a complete zlib stream like Python's `zlib.decompress`; `None` on any error or
/// incomplete stream.
pub fn zlib_decompress(data: &[u8]) -> Option<Vec<u8>> {
    let mut z = Inflate::new();
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let (n, st) = z.inflate(&data[pos..], &mut out, 1 << 20);
        pos += n;
        match st {
            Status::StreamEnd => return Some(out),
            Status::Ok => {
                if pos >= data.len() && n == 0 {
                    return None;
                }
            }
            _ => return None,
        }
    }
}
