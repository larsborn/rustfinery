//! ACE archives: a port of the parts of `refinery.lib.thirdparty.acefile` that the unit `xtace`
//! relies on. The port follows the Python module statement by statement, because the errors of
//! the module depend on the order in which it reads: the bit stream that refills itself from a
//! file-like object in blocks, the file segments that share the position of one file, and the
//! dictionary that all members of an archive share.

mod tables;

use crate::error::Error;

/// `FILE_BLOCKSIZE`: the size of the blocks in which the module reads.
const FILE_BLOCKSIZE: u64 = 131072;

/// The exceptions that the Python module raises.
#[derive(Debug, Clone)]
pub enum AceError {
    MainHeaderNotFound(String),
    MultiVolume(String),
    Corrupted(String),
    Encrypted(String),
    UnknownMethod(String),
    /// `ValueError`, which is no `AceError`; reading a member turns it into one.
    Value(String),
    /// `EOFError`, which is no `AceError`.
    Eof(String),
    /// `IndexError`.
    Index(String),
    /// `AssertionError`.
    Assertion,
    /// `ZeroDivisionError`.
    ZeroDivision,
    /// `struct.error`.
    Struct(String),
    /// `MemoryError`.
    Memory,
    /// The Python module does not terminate for this input, see bugs/archives1.md.
    Hang(String),
}

type R<T> = std::result::Result<T, AceError>;

impl AceError {
    /// Whether the exception is an `AceError`.
    fn is_ace(&self) -> bool {
        matches!(
            self,
            AceError::MainHeaderNotFound(_)
                | AceError::MultiVolume(_)
                | AceError::Corrupted(_)
                | AceError::Encrypted(_)
                | AceError::UnknownMethod(_)
        )
    }
}

impl From<AceError> for Error {
    fn from(error: AceError) -> Error {
        match error {
            AceError::MainHeaderNotFound(m)
            | AceError::MultiVolume(m)
            | AceError::Corrupted(m)
            | AceError::Encrypted(m)
            | AceError::UnknownMethod(m)
            | AceError::Value(m)
            | AceError::Eof(m)
            | AceError::Struct(m)
            | AceError::Hang(m) => Error::Value(m),
            AceError::Index(m) => Error::Index(m),
            AceError::Assertion => Error::Value(String::new()),
            AceError::ZeroDivision => Error::ZeroDivision("integer division or modulo by zero".into()),
            AceError::Memory => Error::Value("out of memory".into()),
        }
    }
}

fn corrupted<T>(message: &str) -> R<T> {
    Err(AceError::Corrupted(message.to_string()))
}

fn list_index<T>() -> R<T> {
    Err(AceError::Index("list index out of range".into()))
}

/// The number of bits of a non-negative integer: `int.bit_length`.
fn bit_length(value: u128) -> u32 {
    128 - value.leading_zeros()
}

/// The index of a Python list of the given length for an index that can be negative.
fn pyindex(length: usize, index: i64) -> R<usize> {
    let index = if index < 0 { index + length as i64 } else { index };
    if index < 0 || index >= length as i64 {
        return list_index();
    }
    Ok(index as usize)
}

// ---------------------------------------------------------------------------------------------
// file-like objects

/// The file that contains the archive: `MemoryFile`, whose position cannot leave the data.
struct File<'a> {
    data: &'a [u8],
    cursor: usize,
}

impl<'a> File<'a> {
    fn seek(&mut self, position: u64) {
        self.cursor = position.min(self.data.len() as u64) as usize;
    }

    fn skip(&mut self, count: u64) {
        self.seek((self.cursor as u64).saturating_add(count));
    }

    fn read(&mut self, count: u64) -> &'a [u8] {
        let end = (self.cursor as u64).saturating_add(count).min(self.data.len() as u64) as usize;
        let result = &self.data[self.cursor..end];
        self.cursor = end;
        result
    }
}

/// `FileSegmentIO`: a part of the file. It has no position of its own.
#[derive(Clone, Copy)]
struct Segment {
    base: u64,
    eof: u64,
}

impl Segment {
    fn tell_absolute(&self, file: &File) -> R<u64> {
        let position = file.cursor as u64;
        if position < self.base || position > self.eof {
            return Err(AceError::Assertion);
        }
        Ok(position)
    }

    fn tell(&self, file: &File) -> R<u64> {
        Ok(self.tell_absolute(file)? - self.base)
    }

    fn seek_to(&self, file: &mut File, position: u64) -> R<()> {
        if position < self.base || position > self.eof {
            return Err(AceError::Assertion);
        }
        file.seek(position);
        Ok(())
    }

    fn seek_set(&self, file: &mut File, offset: u64) -> R<()> {
        self.seek_to(file, self.base.saturating_add(offset))
    }

    fn seek_end(&self, file: &mut File) -> R<()> {
        self.seek_to(file, self.eof)
    }

    fn read<'a>(&self, file: &mut File<'a>, count: u64) -> R<&'a [u8]> {
        let position = self.tell_absolute(file)?;
        let amount = count.min(self.eof - position);
        if amount == 0 {
            return Ok(&[]);
        }
        Ok(file.read(amount))
    }
}

/// `MultipleFilesIO`: the segments of a member that continues in further headers.
struct Multi {
    files: Vec<Segment>,
    sizes: Vec<u64>,
    index: usize,
    position: u64,
    eof: u64,
}

impl Multi {
    fn new(files: Vec<Segment>, file: &mut File) -> R<Multi> {
        let mut sizes = Vec::with_capacity(files.len());
        for segment in &files {
            segment.seek_end(file)?;
            sizes.push(segment.tell(file)?);
        }
        files[0].seek_set(file, 0)?;
        let eof = sizes.iter().sum();
        Ok(Multi { files, sizes, index: 0, position: 0, eof })
    }

    /// `seek(0, 0)` and `seek(0, 2)`; the position that `tell` reports is not updated.
    fn seek(&mut self, file: &mut File, end: bool) -> R<()> {
        let mut relative = if end { self.eof } else { 0 };
        let mut index = 0;
        while relative > self.sizes[index] {
            relative -= self.sizes[index];
            index += 1;
        }
        self.files[index].seek_set(file, relative)?;
        self.index = index;
        Ok(())
    }

    fn read(&mut self, file: &mut File, count: u64) -> R<Vec<u8>> {
        let mut out = Vec::new();
        let mut have: u64 = 0;
        while have < count {
            if self.index >= self.files.len() {
                break;
            }
            let chunk = self.files[self.index].read(file, count - have)?;
            if chunk.is_empty() {
                self.index += 1;
                if self.index < self.files.len() {
                    self.files[self.index].seek_set(file, 0)?;
                }
                continue;
            }
            out.extend_from_slice(chunk);
            self.position += chunk.len() as u64;
            have += chunk.len() as u64;
        }
        Ok(out)
    }
}

/// The file-like object of a member.
enum Source {
    Segment(Segment),
    Multi(Multi),
}

impl Source {
    fn seek_start(&mut self, file: &mut File) -> R<()> {
        match self {
            Source::Segment(segment) => segment.seek_set(file, 0),
            Source::Multi(multi) => multi.seek(file, false),
        }
    }

    fn seek_end(&mut self, file: &mut File) -> R<()> {
        match self {
            Source::Segment(segment) => segment.seek_end(file),
            Source::Multi(multi) => multi.seek(file, true),
        }
    }

    fn tell(&self, file: &File) -> R<u64> {
        match self {
            Source::Segment(segment) => segment.tell(file),
            Source::Multi(multi) => Ok(multi.position),
        }
    }

    fn read(&mut self, file: &mut File, count: u64) -> R<Vec<u8>> {
        match self {
            Source::Segment(segment) => Ok(segment.read(file, count)?.to_vec()),
            Source::Multi(multi) => multi.read(file, count),
        }
    }
}

/// What the decompression reads from.
trait Reader {
    fn read(&mut self, count: u64) -> R<Vec<u8>>;
}

struct PlainReader<'r, 'a> {
    source: &'r mut Source,
    file: &'r mut File<'a>,
}

impl Reader for PlainReader<'_, '_> {
    fn read(&mut self, count: u64) -> R<Vec<u8>> {
        self.source.read(self.file, count)
    }
}

/// `io.BytesIO`, for comments.
struct BytesReader<'a> {
    data: &'a [u8],
}

impl Reader for BytesReader<'_> {
    fn read(&mut self, count: u64) -> R<Vec<u8>> {
        let count = count.min(self.data.len() as u64) as usize;
        let (head, tail) = self.data.split_at(count);
        self.data = tail;
        Ok(head.to_vec())
    }
}

/// `EncryptedFileIO`.
struct EncryptedReader<'r, 'a> {
    source: &'r mut Source,
    file: &'r mut File<'a>,
    engine: AceBlowfish,
    buffer: Vec<u8>,
}

impl<'r, 'a> EncryptedReader<'r, 'a> {
    fn new(source: &'r mut Source, file: &'r mut File<'a>, engine: AceBlowfish) -> R<Self> {
        source.seek_end(file)?;
        source.tell(file)?;
        source.seek_start(file)?;
        Ok(EncryptedReader { source, file, engine, buffer: Vec::new() })
    }
}

impl Reader for EncryptedReader<'_, '_> {
    fn read(&mut self, count: u64) -> R<Vec<u8>> {
        let n = count.min(usize::MAX as u64) as usize;
        if n < self.buffer.len() {
            let rest = self.buffer.split_off(n);
            return Ok(std::mem::replace(&mut self.buffer, rest));
        }
        let want = (n - self.buffer.len()) as u64;
        let mut read = want;
        if want % 8 != 0 {
            read += 8 - want % 8;
        }
        let data = self.source.read(self.file, read)?;
        if data.len() % 8 != 0 {
            return corrupted("Truncated ciphertext block");
        }
        let data = self.engine.decrypt(&data);
        let split = n.min(data.len());
        let mut result = std::mem::take(&mut self.buffer);
        result.extend_from_slice(&data[..split]);
        self.buffer = data[split..].to_vec();
        Ok(result)
    }
}

// ---------------------------------------------------------------------------------------------
// encryption

/// `AceBlowfish`: Blowfish in CBC mode over little-endian words, with a key that is derived
/// from the password by one round of a SHA-1 that pads differently and does not rotate the
/// message schedule. The tables of the module differ from the standard ones (see `tables`).
struct AceBlowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
    last: [u32; 2],
}

impl AceBlowfish {
    fn new(password: &[u8]) -> AceBlowfish {
        let key = Self::derive_key(password);
        let mut p = tables::P;
        for (index, word) in p.iter_mut().enumerate() {
            *word ^= key[index % key.len()];
        }
        let mut engine = AceBlowfish { p, s: [tables::S0, tables::S1, tables::S2, tables::S3], last: [0, 0] };
        let (mut l, mut r) = (0u32, 0u32);
        for index in (0..18).step_by(2) {
            (l, r) = engine.encrypt_block(l, r);
            engine.p[index] = l;
            engine.p[index + 1] = r;
        }
        for box_index in 0..4 {
            for index in (0..256).step_by(2) {
                (l, r) = engine.encrypt_block(l, r);
                engine.s[box_index][index] = l;
                engine.s[box_index][index + 1] = r;
            }
        }
        engine
    }

    fn func(&self, x: u32) -> u32 {
        let h = self.s[0][(x >> 24) as usize].wrapping_add(self.s[1][(x >> 16 & 0xFF) as usize]);
        (h ^ self.s[2][(x >> 8 & 0xFF) as usize]).wrapping_add(self.s[3][(x & 0xFF) as usize])
    }

    fn encrypt_block(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        for index in (0..16).step_by(2) {
            l ^= self.p[index];
            r ^= self.func(l);
            r ^= self.p[index + 1];
            l ^= self.func(r);
        }
        l ^= self.p[16];
        r ^= self.p[17];
        (r, l)
    }

    fn decrypt_block(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        for index in (2..=16).rev().step_by(2) {
            l ^= self.p[index + 1];
            r ^= self.func(l);
            r ^= self.p[index];
            l ^= self.func(r);
        }
        l ^= self.p[1];
        r ^= self.p[0];
        (r, l)
    }

    fn derive_key(password: &[u8]) -> [u32; 5] {
        let password = &password[..password.len().min(50)];
        let mut buffer = password.to_vec();
        buffer.push(0x80);
        buffer.resize(60, 0);
        let mut state = [0u32; 80];
        for index in 0..15 {
            state[index] = u32::from_le_bytes(buffer[index * 4..index * 4 + 4].try_into().unwrap());
        }
        state[15] = (password.len() as u32) << 3;
        for index in 16..80 {
            state[index] = state[index - 16] ^ state[index - 14] ^ state[index - 8] ^ state[index - 3];
        }
        const INIT: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
        let [mut a, mut b, mut c, mut d, mut e] = INIT;
        for (index, word) in state.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | (!b & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(*word).wrapping_add(k);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        [
            a.wrapping_add(INIT[0]),
            b.wrapping_add(INIT[1]),
            c.wrapping_add(INIT[2]),
            d.wrapping_add(INIT[3]),
            e.wrapping_add(INIT[4]),
        ]
    }

    /// Decrypts complete blocks; the last block of ciphertext is kept for the next call.
    fn decrypt(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.chunks_exact(8) {
            let cl = u32::from_le_bytes(chunk[..4].try_into().unwrap());
            let cr = u32::from_le_bytes(chunk[4..].try_into().unwrap());
            let (pl, pr) = self.decrypt_block(cl, cr);
            let (pl, pr) = (pl ^ self.last[0], pr ^ self.last[1]);
            self.last = [cl, cr];
            out.extend_from_slice(&pl.to_le_bytes());
            out.extend_from_slice(&pr.to_le_bytes());
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// bit stream

/// `BitStream`: bits of little-endian words of 32 bits, most significant bit first.
struct BitStream<'r> {
    file: &'r mut dyn Reader,
    buffer: Vec<u32>,
    length: i64,
    position: i64,
}

impl<'r> BitStream<'r> {
    fn new(file: &'r mut dyn Reader) -> R<BitStream<'r>> {
        let mut stream = BitStream { file, buffer: Vec::new(), length: 0, position: 0 };
        stream.refill()?;
        Ok(stream)
    }

    fn refill(&mut self) -> R<()> {
        let data = self.file.read(FILE_BLOCKSIZE)?;
        if data.is_empty() {
            return Err(AceError::Eof("Cannot refill beyond EOF".into()));
        }
        if data.len() % 4 != 0 {
            return Err(AceError::Value("Truncated 32-bit word from file-like object".into()));
        }
        let mut buffer = Vec::with_capacity(data.len() / 4 + 2);
        if let Some(last) = self.buffer.last() {
            buffer.push(*last);
        }
        buffer.extend(data.chunks_exact(4).map(|word| u32::from_le_bytes(word.try_into().unwrap())));
        if self.position > 0 {
            self.position -= self.length - 32;
        }
        self.buffer = buffer;
        self.length = 32 * self.buffer.len() as i64;
        Ok(())
    }

    fn word(&self, index: i64) -> R<u64> {
        if index < 0 {
            return Err(AceError::Index("array index out of range".into()));
        }
        match self.buffer.get(index as usize) {
            Some(word) => Ok(*word as u64),
            None => Err(AceError::Index("array index out of range".into())),
        }
    }

    fn getbits(value: u64, start: u32, length: u32) -> u64 {
        let mask = ((0xFFFF_FFFFu64 << (32 - length)) & 0xFFFF_FFFF) >> start;
        (value & mask) >> (32 - length - start)
    }

    fn skip_bits(&mut self, bits: u32) -> R<()> {
        if self.position + bits as i64 > self.length {
            self.refill()?;
        }
        self.position += bits as i64;
        Ok(())
    }

    /// At most 64 bits; the Python class has no limit, which only matters for input that asks
    /// for more bits than any stream has.
    fn peek_bits(&mut self, bits: u32) -> R<u64> {
        if bits > 64 {
            return Err(AceError::Eof("Cannot refill beyond EOF".into()));
        }
        if self.position + bits as i64 > self.length {
            match self.refill() {
                Ok(()) => {}
                Err(AceError::Eof(message)) => {
                    if self.buffer.len() as i64 * 32 == self.length {
                        self.buffer.push(0);
                    }
                    if self.position + bits as i64 > self.length + 31 {
                        return Err(AceError::Eof(message));
                    }
                }
                Err(error) => return Err(error),
            }
        }
        if self.position < 0 {
            return Err(AceError::Index("array index out of range".into()));
        }
        let offset = (self.position % 32) as u32;
        let mut peeked = bits.min(32 - offset);
        let mut result = Self::getbits(self.word(self.position / 32)?, offset, peeked) as u128;
        while bits - peeked >= 32 {
            result <<= 32;
            result += self.word((self.position + peeked as i64) / 32)? as u128;
            peeked += 32;
        }
        if bits - peeked > 0 {
            result <<= bits - peeked;
            result += Self::getbits(self.word((self.position + peeked as i64) / 32)?, 0, bits - peeked) as u128;
        }
        Ok(result as u64)
    }

    fn read_bits(&mut self, bits: u32) -> R<u64> {
        let value = self.peek_bits(bits)?;
        self.skip_bits(bits)?;
        Ok(value)
    }

    fn read_golomb_rice(&mut self, r_bits: u32, signed: bool) -> R<i128> {
        let mut value: i128 = if r_bits == 0 { 0 } else { self.read_bits(r_bits)? as i128 };
        while self.read_bits(1)? == 1 {
            value += 1i128 << r_bits;
        }
        if !signed {
            return Ok(value);
        }
        Ok(if value & 1 != 0 { -(value >> 1) - 1 } else { value >> 1 })
    }

    fn read_knownwidth_uint(&mut self, bits: u32) -> R<u64> {
        if bits < 2 {
            return Ok(bits as u64);
        }
        let bits = bits - 1;
        Ok(self.read_bits(bits)? + (1 << bits))
    }
}

// ---------------------------------------------------------------------------------------------
// compression modes

const MODE_LZ77: u64 = 0;
const MODE_LZ77_DELTA: u64 = 1;
const MODE_LZ77_EXE: u64 = 2;
const MODE_SOUND_8: u64 = 3;
const MODE_SOUND_32B: u64 = 6;
const MODE_PIC: u64 = 7;

/// `AceMode`: the mode of a block and its parameters.
#[derive(Clone, Copy)]
struct AceMode {
    mode: u64,
    delta_dist: u64,
    delta_len: u64,
    exe_mode: u64,
}

impl AceMode {
    fn new(mode: u64) -> AceMode {
        AceMode { mode, delta_dist: 0, delta_len: 0, exe_mode: 0 }
    }

    fn read_from(bs: &mut BitStream) -> R<AceMode> {
        let mut mode = AceMode::new(bs.read_bits(8)?);
        if mode.mode == MODE_LZ77_DELTA {
            mode.delta_dist = bs.read_bits(8)?;
            mode.delta_len = bs.read_bits(17)?;
        } else if mode.mode == MODE_LZ77_EXE {
            mode.exe_mode = bs.read_bits(8)?;
        }
        Ok(mode)
    }
}

// ---------------------------------------------------------------------------------------------
// Huffman

/// `Huffman.Tree`: a table from codes of the maximal width to symbols, and the widths of the
/// codes of the symbols.
struct Tree {
    codes: Vec<u16>,
    widths: Vec<u32>,
    max_width: u32,
}

impl Tree {
    fn read_symbol(&self, bs: &mut BitStream) -> R<usize> {
        let code = bs.peek_bits(self.max_width)? as usize;
        if code >= self.codes.len() {
            return corrupted("maxwidth_code >= len(codes)");
        }
        let symbol = self.codes[code] as usize;
        bs.skip_bits(self.widths[symbol])?;
        Ok(symbol)
    }
}

const WIDTHWIDTHBITS: u32 = 3;
const MAXWIDTHWIDTH: u32 = (1 << WIDTHWIDTHBITS) - 1;

/// `Huffman._quicksort`: sorts both lists in descending order of the keys. The trees depend on
/// the order in which this sort leaves equal keys.
fn quicksort(keys: &mut [u32], values: &mut [usize]) -> R<()> {
    fn subrange(keys: &mut [u32], values: &mut [usize], left: i64, right: i64) -> R<()> {
        let length = keys.len();
        let mut new_left = left;
        let mut new_right = right;
        let m = keys[pyindex(length, right)?];
        loop {
            while keys[pyindex(length, new_left)?] > m {
                new_left += 1;
            }
            while keys[pyindex(length, new_right)?] < m {
                new_right -= 1;
            }
            if new_left <= new_right {
                let (a, b) = (pyindex(length, new_left)?, pyindex(length, new_right)?);
                keys.swap(a, b);
                values.swap(a, b);
                new_left += 1;
                new_right -= 1;
            }
            if new_left >= new_right {
                break;
            }
        }
        if left < new_right {
            if left < new_right - 1 {
                subrange(keys, values, left, new_right)?;
            } else {
                let (a, b) = (pyindex(length, left)?, pyindex(length, new_right)?);
                if keys[a] < keys[b] {
                    keys.swap(a, b);
                    values.swap(a, b);
                }
            }
        }
        if right > new_left {
            if new_left < right - 1 {
                subrange(keys, values, new_left, right)?;
            } else {
                let (a, b) = (pyindex(length, new_left)?, pyindex(length, right)?);
                if keys[a] < keys[b] {
                    keys.swap(a, b);
                    values.swap(a, b);
                }
            }
        }
        Ok(())
    }
    subrange(keys, values, 0, keys.len() as i64 - 1)
}

/// `Huffman._make_tree`.
fn make_tree(mut widths: Vec<u32>, max_width: u32) -> R<Tree> {
    let mut sorted_symbols: Vec<usize> = (0..widths.len()).collect();
    let mut sorted_widths = widths.clone();
    quicksort(&mut sorted_widths, &mut sorted_symbols)?;
    let mut used = 0;
    while used < sorted_widths.len() && sorted_widths[used] != 0 {
        used += 1;
    }
    if used < 2 {
        widths[sorted_symbols[0]] = 1;
        if used == 0 {
            used += 1;
        }
    }
    sorted_symbols.truncate(used);
    sorted_widths.truncate(used);
    let mut codes: Vec<u16> = Vec::new();
    let max_codes = 1usize << max_width;
    for (symbol, width) in sorted_symbols.iter().rev().zip(sorted_widths.iter().rev()) {
        if *width > max_width {
            return corrupted("wdt > max_width");
        }
        let repeat = 1usize << (max_width - width);
        codes.extend(std::iter::repeat_n(*symbol as u16, repeat));
        if codes.len() > max_codes {
            return corrupted("len(codes) > max_codes");
        }
    }
    Ok(Tree { codes, widths, max_width })
}

/// `Huffman.read_tree`.
fn read_tree(bs: &mut BitStream, max_width: u32, num_codes: usize) -> R<Tree> {
    let mut num_widths = bs.read_bits(9)? as usize + 1;
    if num_widths > num_codes + 1 {
        num_widths = num_codes + 1;
    }
    let lower_width = bs.read_bits(4)? as u32;
    let upper_width = bs.read_bits(4)? as u32;
    let mut width_widths = Vec::with_capacity(upper_width as usize + 1);
    for _ in 0..upper_width + 1 {
        width_widths.push(bs.read_bits(WIDTHWIDTHBITS)? as u32);
    }
    let width_tree = make_tree(width_widths, MAXWIDTHWIDTH)?;
    let mut widths: Vec<u32> = Vec::with_capacity(num_widths);
    while widths.len() < num_widths {
        let symbol = width_tree.read_symbol(bs)? as u32;
        if symbol < upper_width {
            widths.push(symbol);
        } else {
            let length = (bs.read_bits(4)? as usize + 4).min(num_widths - widths.len());
            widths.resize(widths.len() + length, 0);
        }
    }
    if upper_width > 0 {
        for index in 1..widths.len() {
            widths[index] = (widths[index] + widths[index - 1]) % upper_width;
        }
    }
    for width in widths.iter_mut() {
        if *width > 0 {
            *width += lower_width;
        }
    }
    make_tree(widths, max_width)
}

// ---------------------------------------------------------------------------------------------
// LZ77

const LZ_MAXCODEWIDTH: u32 = 11;
const LZ_MAXDISTATLEN2: u64 = 255;
const LZ_MAXDISTATLEN3: u64 = 8191;
const LZ_MINDICSIZE: usize = 1 << 10;
const LZ_MAXDICSIZE: usize = 1 << 22;
const LZ_TYPECODE: usize = 260 + 22 + 1;
const LZ_NUMMAINCODES: usize = 260 + 22 + 2;
const LZ_NUMLENCODES: usize = 256 - 1;

/// `LZ77.SymbolReader`.
struct LzSymbols {
    main_tree: Option<Tree>,
    len_tree: Option<Tree>,
    syms_to_read: i64,
}

impl LzSymbols {
    fn new() -> LzSymbols {
        LzSymbols { main_tree: None, len_tree: None, syms_to_read: 0 }
    }

    fn read_main_symbol(&mut self, bs: &mut BitStream) -> R<usize> {
        if self.syms_to_read == 0 {
            self.main_tree = Some(read_tree(bs, LZ_MAXCODEWIDTH, LZ_NUMMAINCODES)?);
            self.len_tree = Some(read_tree(bs, LZ_MAXCODEWIDTH, LZ_NUMLENCODES)?);
            self.syms_to_read = bs.read_bits(15)? as i64;
        }
        self.syms_to_read -= 1;
        match &self.main_tree {
            Some(tree) => tree.read_symbol(bs),
            None => Err(AceError::Value("the symbol reader has no tree".into())),
        }
    }

    fn read_len_symbol(&mut self, bs: &mut BitStream) -> R<usize> {
        match &self.len_tree {
            Some(tree) => tree.read_symbol(bs),
            None => Err(AceError::Value("the symbol reader has no tree".into())),
        }
    }
}

/// `LZ77`, with its dictionary, which is also the buffer of the output and which is never
/// emptied: all members of an archive see what the members before them left in it.
struct Lz77 {
    dictionary: Vec<u8>,
    dicsize: usize,
    symbols: LzSymbols,
    history: Vec<u64>,
}

impl Lz77 {
    fn new() -> Lz77 {
        Lz77 { dictionary: Vec::new(), dicsize: LZ_MINDICSIZE, symbols: LzSymbols::new(), history: vec![0; 4] }
    }

    fn reinit(&mut self) {
        self.symbols = LzSymbols::new();
        self.history = vec![0; 4];
    }

    fn dic_setsize(&mut self, dicsize: usize) {
        self.dicsize = dicsize.max(self.dicsize).min(LZ_MAXDICSIZE);
    }

    fn truncate(&mut self) {
        if self.dictionary.len() > 4 * self.dicsize {
            let start = self.dictionary.len() - self.dicsize;
            self.dictionary.drain(..start);
        }
    }

    fn dic_register(&mut self, data: &[u8]) {
        self.dictionary.extend_from_slice(data);
        self.truncate();
    }

    fn copy(&mut self, distance: u64, count: u64) -> R<()> {
        let length = self.dictionary.len() as u64;
        if distance > length {
            return corrupted("LZ77 copy src out of bounds");
        }
        let source = (length - distance) as usize;
        self.dictionary.reserve(count as usize);
        for index in source..source + count as usize {
            let byte = self.dictionary[index];
            self.dictionary.push(byte);
        }
        Ok(())
    }

    /// `LZ77.read`: the bytes that were produced, and the mode that ends the block if there
    /// is one.
    fn read(&mut self, bs: &mut BitStream, want_size: i128) -> R<(Vec<u8>, Option<AceMode>)> {
        if want_size <= 0 {
            return Err(AceError::Assertion);
        }
        let mut have_size: i128 = 0;
        let mut next_mode = None;
        while have_size < want_size {
            let symbol = self.symbols.read_main_symbol(bs)?;
            if symbol <= 255 {
                self.dictionary.push(symbol as u8);
                have_size += 1;
            } else if symbol < LZ_TYPECODE {
                let mut copy_len;
                let mut copy_dist;
                if symbol <= 259 {
                    copy_len = self.symbols.read_len_symbol(bs)? as u64;
                    let offset = symbol & 0x03;
                    copy_dist = self.history.remove(4 - offset - 1);
                    self.history.push(copy_dist);
                    copy_len += if offset > 1 { 3 } else { 2 };
                } else {
                    copy_dist = bs.read_knownwidth_uint((symbol - 260) as u32)?;
                    copy_len = self.symbols.read_len_symbol(bs)? as u64;
                    self.history.remove(0);
                    self.history.push(copy_dist);
                    copy_len += if copy_dist <= LZ_MAXDISTATLEN2 {
                        2
                    } else if copy_dist <= LZ_MAXDISTATLEN3 {
                        3
                    } else {
                        4
                    };
                }
                copy_dist += 1;
                if have_size + copy_len as i128 > want_size {
                    return corrupted("LZ77 copy exceeds want_size");
                }
                self.copy(copy_dist, copy_len)?;
                have_size += copy_len as i128;
            } else if symbol == LZ_TYPECODE {
                next_mode = Some(AceMode::read_from(bs)?);
                break;
            } else {
                return corrupted("LZ77 symbol > LZ77.TYPECODE");
            }
        }
        let have = have_size as usize;
        let chunk = self.dictionary[self.dictionary.len() - have..].to_vec();
        self.truncate();
        Ok((chunk, next_mode))
    }
}

// ---------------------------------------------------------------------------------------------
// SOUND

const SOUND_RUNLENCODES: i64 = 32;
const SOUND_TYPECODE: i64 = 256 + SOUND_RUNLENCODES;
const SOUND_NUMCODES: usize = 256 + 32 + 1;
const SOUND_MAXCODEWIDTH: u32 = 10;
const SOUND_NUMCHANNELS: [usize; 4] = [1, 2, 3, 3];
const SOUND_USECHANNELS: [[usize; 4]; 4] = [[0, 0, 0, 0], [0, 1, 0, 1], [0, 1, 0, 2], [1, 0, 2, 0]];

/// `Sound.SymbolReader`.
struct SoundSymbols {
    trees: Vec<Option<Tree>>,
    syms_to_read: i64,
}

impl SoundSymbols {
    fn read_symbol(&mut self, bs: &mut BitStream, model: usize) -> R<i64> {
        if self.syms_to_read == 0 {
            for index in 0..self.trees.len() {
                self.trees[index] = Some(read_tree(bs, SOUND_MAXCODEWIDTH, SOUND_NUMCODES)?);
            }
            self.syms_to_read = bs.read_bits(15)? as i64;
        }
        self.syms_to_read -= 1;
        match self.trees.get(model) {
            Some(Some(tree)) => Ok(tree.read_symbol(bs)? as i64),
            Some(None) => Err(AceError::Value("the symbol reader has no tree".into())),
            None => list_index(),
        }
    }
}

/// The table of `classinit_sound_quantizer`, for an index that can be negative.
fn sound_quantizer(index: i64) -> R<i64> {
    let index = pyindex(256, index)? as i64;
    let magnitude = if index > 128 { 256 - index } else { index };
    Ok(bit_length(magnitude as u128) as i64)
}

fn c_schar(value: i64) -> i64 {
    (value + 128).rem_euclid(256) - 128
}

fn c_uchar(value: i64) -> i64 {
    value & 0xFF
}

/// What `Sound.Channel.get` returns.
enum Sample {
    Value(i64),
    Mode(AceMode),
}

/// `Sound.Channel`.
#[derive(Default)]
struct Channel {
    model_base_idx: usize,
    pred_dif_cnt: [i64; 2],
    last_pred_dif_cnt: [i64; 2],
    rar_dif_cnt: [i64; 4],
    rar_coeff: [i64; 4],
    rar_dif: [i64; 9],
    byte_count: i64,
    last_sample: i64,
    last_delta: i64,
    adapt_model_cnt: i64,
    adapt_model_use: i64,
    get_state: i64,
    get_code: i64,
}

impl Channel {
    fn get(&mut self, bs: &mut BitStream, symbols: &mut SoundSymbols) -> R<Sample> {
        if self.get_state != 2 {
            let mut model = (self.get_state << 1) as usize;
            if model == 0 {
                model += self.adapt_model_use as usize;
            }
            model += self.model_base_idx;
            self.get_code = symbols.read_symbol(bs, model)?;
            if self.get_code == SOUND_TYPECODE {
                return Ok(Sample::Mode(AceMode::read_from(bs)?));
            }
        }
        let mut value = 0;
        if self.get_state == 0 {
            if self.get_code >= SOUND_RUNLENCODES {
                value = self.get_code - SOUND_RUNLENCODES;
                self.adapt_model_cnt = (self.adapt_model_cnt * 7 >> 3) + value;
                self.adapt_model_use = if self.adapt_model_cnt > 40 { 1 } else { 0 };
            } else {
                self.get_state = 2;
            }
        } else if self.get_state == 1 {
            value = self.get_code;
            self.get_state = 0;
        }
        if self.get_state == 2 {
            if self.get_code == 0 {
                self.get_state = 1;
            } else {
                self.get_code -= 1;
            }
            value = 0;
        }
        Ok(Sample::Value(if value & 1 != 0 { 255 - (value >> 1) } else { value >> 1 }))
    }

    fn rar_predict(&self) -> i64 {
        if self.pred_dif_cnt[0] > self.pred_dif_cnt[1] {
            self.last_sample
        } else {
            self.get_predicted_sample()
        }
    }

    fn rar_adjust(&mut self, sample: i64) -> R<()> {
        self.byte_count += 1;
        let pred_sample = self.get_predicted_sample();
        let pred_dif = c_schar(pred_sample - sample) << 3;
        for index in 0..4 {
            self.rar_dif[2 * index] += (pred_dif - self.rar_dif_cnt[index]).abs();
            self.rar_dif[2 * index + 1] += (pred_dif + self.rar_dif_cnt[index]).abs();
        }
        self.rar_dif[8] += pred_dif.abs();
        self.last_delta = c_schar(sample - self.last_sample);
        self.pred_dif_cnt[0] += sound_quantizer(pred_dif >> 3)?;
        self.pred_dif_cnt[1] += sound_quantizer(self.last_sample - sample)?;
        self.last_sample = sample;
        if self.byte_count & 0x1F == 0 {
            let mut min_dif = 0xFFFF;
            let mut min_dif_pos = None;
            for index in (0..9).rev() {
                if self.rar_dif[index] <= min_dif {
                    min_dif = self.rar_dif[index];
                    min_dif_pos = Some(index);
                }
                self.rar_dif[index] = 0;
            }
            let Some(min_dif_pos) = min_dif_pos else {
                return Err(AceError::Value(
                    "cannot access local variable 'min_dif_pos' where it is not associated with a value".into(),
                ));
            };
            if min_dif_pos != 8 {
                let index = min_dif_pos >> 1;
                if min_dif_pos & 1 == 0 {
                    if self.rar_coeff[index] >= -16 {
                        self.rar_coeff[index] -= 1;
                    }
                } else if self.rar_coeff[index] <= 16 {
                    self.rar_coeff[index] += 1;
                }
            }
            if self.byte_count & 0xFF == 0 {
                for index in 0..2 {
                    self.pred_dif_cnt[index] -= self.last_pred_dif_cnt[index];
                    self.last_pred_dif_cnt[index] = self.pred_dif_cnt[index];
                }
            }
        }
        self.rar_dif_cnt[3] = self.rar_dif_cnt[2];
        self.rar_dif_cnt[2] = self.rar_dif_cnt[1];
        self.rar_dif_cnt[1] = self.last_delta - self.rar_dif_cnt[0];
        self.rar_dif_cnt[0] = self.last_delta;
        Ok(())
    }

    fn get_predicted_sample(&self) -> i64 {
        c_uchar(
            (8 * self.last_sample
                + self.rar_coeff[0] * self.rar_dif_cnt[0]
                + self.rar_coeff[1] * self.rar_dif_cnt[1]
                + self.rar_coeff[2] * self.rar_dif_cnt[2]
                + self.rar_coeff[3] * self.rar_dif_cnt[3])
                >> 3,
        )
    }
}

/// `Sound`.
struct Sound {
    mode: usize,
    symbols: SoundSymbols,
    channels: Vec<Channel>,
}

impl Sound {
    fn new() -> Sound {
        Sound { mode: 0, symbols: SoundSymbols { trees: Vec::new(), syms_to_read: 0 }, channels: Vec::new() }
    }

    fn reinit(&mut self, mode: u64) {
        self.mode = (mode - MODE_SOUND_8) as usize;
        let num_channels = SOUND_NUMCHANNELS[self.mode];
        self.symbols = SoundSymbols { trees: (0..num_channels * 3).map(|_| None).collect(), syms_to_read: 0 };
        self.channels = (0..num_channels).map(|index| Channel { model_base_idx: 3 * index, ..Channel::default() }).collect();
    }

    fn read(&mut self, bs: &mut BitStream, want_size: u64) -> R<(Vec<u8>, Option<AceMode>)> {
        let mut chunk = Vec::new();
        let mut next_mode = None;
        for index in 0..(want_size & 0xFFFF_FFFC) {
            let channel = SOUND_USECHANNELS[self.mode][(index % 4) as usize];
            let channel = &mut self.channels[channel];
            let value = match channel.get(bs, &mut self.symbols)? {
                Sample::Mode(mode) => {
                    next_mode = Some(mode);
                    break;
                }
                Sample::Value(value) => value,
            };
            let sample = c_uchar(value + channel.rar_predict());
            chunk.push(sample as u8);
            channel.rar_adjust(c_schar(sample))?;
        }
        Ok((chunk, next_mode))
    }
}

// ---------------------------------------------------------------------------------------------
// PIC

/// `Pic.ErrContext`.
#[derive(Clone)]
struct ErrContext {
    used_counter: i128,
    predictor_number: usize,
    average_counter: i128,
    error_counters: [i64; 4],
}

const PIC_CONTEXTS: usize = 365;

fn err_model() -> Vec<ErrContext> {
    vec![ErrContext { used_counter: 0, predictor_number: 0, average_counter: 4, error_counters: [0; 4] }; PIC_CONTEXTS]
}

/// The table of `classinit_pic_quantizers` for a difference of two pixels.
fn pic_quantizer(difference: i64) -> i64 {
    match difference {
        i64::MIN..=-21 => -4,
        -20..=-7 => -3,
        -6..=-3 => -2,
        -2..=-1 => -1,
        0 => 0,
        1..=2 => 1,
        3..=6 => 2,
        7..=20 => 3,
        _ => 4,
    }
}

/// The table of `classinit_pic_dif_bit_width`, for an index that can be negative.
fn pic_dif_bit_width(index: i64) -> R<i64> {
    let index = pyindex(256, index)? as i64;
    Ok(if index < 128 { bit_length(2 * index as u128) } else { bit_length((2 * (256 - index) - 1) as u128) } as i64)
}

/// `Pic.PixelDecoder` and its three subclasses.
struct PixelDecoder {
    kind: u64,
    a: i64,
    b: i64,
    c: i64,
    d: i64,
    x: i64,
}

impl PixelDecoder {
    fn new(kind: u64) -> PixelDecoder {
        let initial = if kind == 0 { 0 } else { 128 };
        PixelDecoder { kind, a: initial, b: initial, c: initial, d: 0, x: initial }
    }

    fn read_from(bs: &mut BitStream) -> R<PixelDecoder> {
        let kind = bs.read_bits(2)?;
        if kind > 2 {
            return corrupted("Unknown producer requested");
        }
        Ok(PixelDecoder::new(kind))
    }

    fn update_pixel_d(&mut self, thisplane_d: i64, refplane_d: i64) {
        self.d = match self.kind {
            0 => thisplane_d,
            1 => c_uchar(128 + thisplane_d - refplane_d),
            _ => c_uchar(128 + thisplane_d - (refplane_d * 11 >> 4)),
        };
    }

    fn produce(&self, refplane_x: i64) -> i64 {
        match self.kind {
            0 => self.x,
            1 => c_uchar(self.x + refplane_x - 128),
            _ => c_uchar(self.x + (refplane_x * 11 >> 4) - 128),
        }
    }

    fn shift_pixels(&mut self) {
        self.c = self.a;
        self.a = self.d;
        self.b = self.x;
    }

    fn get_context(&self) -> usize {
        let context = 81 * pic_quantizer(self.d - self.a) + 9 * pic_quantizer(self.a - self.c) + pic_quantizer(self.c - self.b);
        context.unsigned_abs() as usize
    }

    fn predict(&self, predictor: usize) -> i64 {
        match predictor {
            0 => self.a,
            1 => self.b,
            2 => (self.a + self.b) >> 1,
            _ => c_uchar(self.a + self.b - self.c),
        }
    }

    fn update_pixel_x(&mut self, bs: &mut BitStream, context: &mut ErrContext) -> R<()> {
        context.used_counter += 1;
        // `c_div` divides as floating point numbers.
        let r = (context.average_counter as f64 / context.used_counter as f64) as u128;
        let epsilon = bs.read_golomb_rice(bit_length(r), true)?;
        let predicted = self.predict(context.predictor_number);
        self.x = ((predicted as i128 + epsilon) & 0xFF) as i64;
        context.average_counter += epsilon.abs();
        if context.used_counter == 128 {
            context.used_counter >>= 1;
            context.average_counter >>= 1;
        }
        let mut best_predictor = 0;
        for index in 0..4 {
            context.error_counters[index] += pic_dif_bit_width(self.x - self.predict(index))?;
            if index == 0 || context.error_counters[index] < context.error_counters[best_predictor] {
                best_predictor = index;
            }
        }
        context.predictor_number = best_predictor;
        if context.error_counters.iter().any(|counter| *counter > 0x7F) {
            for counter in context.error_counters.iter_mut() {
                *counter >>= 1;
            }
        }
        Ok(())
    }
}

/// `Pic`.
struct Pic {
    width: usize,
    planes: usize,
    errmodel_plane0: Vec<ErrContext>,
    errmodel_plane1ton: Vec<ErrContext>,
    prevrow: Vec<u8>,
    leftover: Vec<u8>,
}

impl Pic {
    fn new() -> Pic {
        Pic { width: 0, planes: 0, errmodel_plane0: Vec::new(), errmodel_plane1ton: Vec::new(), prevrow: Vec::new(), leftover: Vec::new() }
    }

    fn reinit(&mut self, bs: &mut BitStream) -> R<()> {
        let width = bs.read_golomb_rice(12, false)?;
        let planes = bs.read_golomb_rice(2, false)?;
        // Python allocates a row of any size or fails with a MemoryError; no input has enough
        // data to fill rows of this size.
        if width + planes > 1 << 28 {
            return Err(AceError::Memory);
        }
        self.width = width as usize;
        self.planes = planes as usize;
        self.errmodel_plane0 = err_model();
        self.errmodel_plane1ton = err_model();
        self.prevrow = vec![0; self.width + self.planes];
        self.leftover = Vec::new();
        Ok(())
    }

    fn row(&mut self, bs: &mut BitStream) -> R<Vec<u8>> {
        let size = self.width + self.planes;
        let mut row = vec![0u8; size];
        for plane in 0..self.planes {
            let (errmodel, mut decoder) = if plane == 0 {
                (&mut self.errmodel_plane0, PixelDecoder::new(0))
            } else {
                (&mut self.errmodel_plane1ton, PixelDecoder::read_from(bs)?)
            };
            decoder.update_pixel_d(
                self.prevrow[pyindex(size, plane as i64)?] as i64,
                self.prevrow[pyindex(size, plane as i64 - 1)?] as i64,
            );
            let mut col = plane;
            while col < self.width {
                decoder.shift_pixels();
                decoder.update_pixel_d(
                    self.prevrow[pyindex(size, (col + self.planes) as i64)?] as i64,
                    self.prevrow[pyindex(size, (col + self.planes) as i64 - 1)?] as i64,
                );
                let context = &mut errmodel[decoder.get_context()];
                decoder.update_pixel_x(bs, context)?;
                row[col] = decoder.produce(row[pyindex(size, col as i64 - 1)?] as i64) as u8;
                col += self.planes;
            }
        }
        let result = row[..self.width].to_vec();
        self.prevrow = row;
        Ok(result)
    }

    fn read(&mut self, bs: &mut BitStream, want_size: u64) -> R<(Vec<u8>, Option<AceMode>)> {
        let mut chunk = std::mem::take(&mut self.leftover);
        let mut next_mode = None;
        while (chunk.len() as u64) < want_size {
            if bs.read_bits(1)? == 0 {
                next_mode = Some(AceMode::read_from(bs)?);
                break;
            }
            let data = self.row(bs)?;
            let n = ((want_size - chunk.len() as u64).min(data.len() as u64)) as usize;
            chunk.extend_from_slice(&data[..n]);
            if n < data.len() {
                self.leftover = data[n..].to_vec();
            }
        }
        Ok((chunk, next_mode))
    }
}

// ---------------------------------------------------------------------------------------------
// the decompression engine

const COMP_STORED: u8 = 0;
const COMP_LZ77: u8 = 1;
const COMP_BLOCKED: u8 = 2;

/// `ACE`: the state of the decompression, which an archive keeps for all of its members.
struct Ace {
    lz77: Lz77,
    sound: Sound,
    pic: Pic,
}

/// `ACE.decompress_comment`.
fn decompress_comment(data: &[u8]) -> R<Vec<u8>> {
    let mut reader = BytesReader { data };
    let mut bs = BitStream::new(&mut reader)?;
    let want_size = bs.read_bits(15)? as usize;
    let tree = read_tree(&mut bs, LZ_MAXCODEWIDTH, LZ_NUMMAINCODES)?;
    let mut comment: Vec<u8> = Vec::new();
    let mut htab = [0usize; 511];
    while comment.len() < want_size {
        let length = comment.len();
        let source = if length > 1 {
            let hval = comment[length - 1] as usize + comment[length - 2] as usize;
            let source = htab[hval];
            htab[hval] = length;
            source
        } else {
            0
        };
        let code = tree.read_symbol(&mut bs)?;
        if code < 256 {
            comment.push(code as u8);
        } else {
            for index in 0..code - 256 + 2 {
                match comment.get(source + index) {
                    Some(byte) => comment.push(*byte),
                    None => return list_index(),
                }
            }
        }
    }
    Ok(comment)
}

impl Ace {
    fn new() -> Ace {
        Ace { lz77: Lz77::new(), sound: Sound::new(), pic: Pic::new() }
    }

    fn decompress_stored(&mut self, f: &mut dyn Reader, filesize: u64, dicsize: usize) -> R<Vec<u8>> {
        self.lz77.dic_setsize(dicsize);
        let mut out = Vec::new();
        let mut produced: u64 = 0;
        while produced < filesize {
            let chunk = f.read((filesize - produced).min(FILE_BLOCKSIZE))?;
            if chunk.is_empty() {
                return corrupted("Truncated stored file");
            }
            self.lz77.dic_register(&chunk);
            produced += chunk.len() as u64;
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    fn decompress_lz77(&mut self, f: &mut dyn Reader, filesize: u64, dicsize: usize) -> R<Vec<u8>> {
        self.lz77.dic_setsize(dicsize);
        self.lz77.reinit();
        let mut bs = BitStream::new(f)?;
        let mut out = Vec::new();
        let mut produced: u64 = 0;
        while produced < filesize {
            let (chunk, next_mode) = self.lz77.read(&mut bs, filesize as i128)?;
            if next_mode.is_some() {
                return corrupted("LZ77.TYPECODE in ACE 1.0 LZ77");
            }
            produced += chunk.len() as u64;
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    fn decompress_blocked(&mut self, f: &mut dyn Reader, filesize: u64, dicsize: usize) -> R<Vec<u8>> {
        let mut bs = BitStream::new(f)?;
        self.lz77.dic_setsize(dicsize);
        self.lz77.reinit();
        let mut exe_leftover: Vec<u8> = Vec::new();
        let mut last_delta: u8 = 0;
        let mut next_mode: Option<AceMode> = None;
        let mut mode = AceMode::new(MODE_LZ77);
        let mut out = Vec::new();
        let mut produced: u64 = 0;
        while produced < filesize {
            if let Some(next) = next_mode.take() {
                if mode.mode != next.mode {
                    if (MODE_SOUND_8..=MODE_SOUND_32B).contains(&next.mode) {
                        self.sound.reinit(next.mode);
                    } else if next.mode == MODE_PIC {
                        self.pic.reinit(&mut bs)?;
                    }
                }
                mode = next;
            }
            let mut outchunk: Vec<u8> = Vec::new();
            if mode.mode == MODE_LZ77_DELTA {
                let mut delta: Vec<u8> = Vec::new();
                while (delta.len() as u64) < mode.delta_len {
                    let (chunk, nm) = self.lz77.read(&mut bs, (mode.delta_len - delta.len() as u64) as i128)?;
                    delta.extend_from_slice(&chunk);
                    if let Some(nm) = nm {
                        if next_mode.is_some() {
                            return corrupted("DELTA clobbers mode");
                        }
                        next_mode = Some(nm);
                        if delta.is_empty() {
                            break;
                        }
                    }
                }
                if delta.is_empty() && next_mode.is_some() {
                    continue;
                }
                for byte in delta.iter_mut() {
                    *byte = byte.wrapping_add(last_delta);
                    last_delta = *byte;
                }
                if mode.delta_dist == 0 {
                    return Err(AceError::ZeroDivision);
                }
                let plane_size = mode.delta_len / mode.delta_dist;
                if mode.delta_len == 0 {
                    // Python never leaves this mode again and never produces anything, see
                    // bugs/archives1.md.
                    return Err(AceError::Hang("the DELTA mode of the ACE compression has no data".into()));
                }
                for plane_pos in 0..plane_size {
                    let mut plane = 0;
                    while plane < mode.delta_len {
                        match delta.get((plane + plane_pos) as usize) {
                            Some(byte) => outchunk.push(*byte),
                            None => return list_index(),
                        }
                        plane += plane_size;
                    }
                }
            } else if mode.mode == MODE_LZ77 || mode.mode == MODE_LZ77_EXE {
                outchunk.append(&mut exe_leftover);
                let want = filesize as i128 - produced as i128 - outchunk.len() as i128;
                let (chunk, nm) = self.lz77.read(&mut bs, want)?;
                next_mode = nm;
                outchunk.extend_from_slice(&chunk);
                if mode.mode == MODE_LZ77_EXE {
                    // The two loops of the Python code share one iterator over the indices.
                    let count = outchunk.len();
                    let mut it = 0;
                    while it < count {
                        let i = it;
                        it += 1;
                        if i + 4 >= count {
                            break;
                        }
                        let position = produced.wrapping_add(i as u64);
                        if outchunk[i] == 0xE8 && mode.exe_mode != 0 {
                            let rel32 = u32::from_le_bytes(outchunk[i + 1..i + 5].try_into().unwrap());
                            let rel32 = rel32.wrapping_sub(position as u32);
                            outchunk[i + 1..i + 5].copy_from_slice(&rel32.to_le_bytes());
                            it += 4;
                        } else if outchunk[i] == 0xE8 || outchunk[i] == 0xE9 {
                            let rel16 = u16::from_le_bytes(outchunk[i + 1..i + 3].try_into().unwrap());
                            let rel16 = rel16.wrapping_sub(position as u16);
                            outchunk[i + 1..i + 3].copy_from_slice(&rel16.to_le_bytes());
                            it += 2;
                        }
                    }
                    while it < count {
                        let i = it;
                        it += 1;
                        let Some(byte) = outchunk.get(i) else {
                            return list_index();
                        };
                        if *byte == 0xE8 || *byte == 0xE9 {
                            exe_leftover = outchunk.split_off(i);
                        }
                    }
                }
            } else if (MODE_SOUND_8..=MODE_SOUND_32B).contains(&mode.mode) {
                let (chunk, nm) = self.sound.read(&mut bs, filesize - produced)?;
                if chunk.is_empty() && nm.is_none() {
                    // Python asks for no samples again and again when less than four bytes
                    // are left of the file, see bugs/archives1.md.
                    return Err(AceError::Hang("the SOUND mode of the ACE compression cannot produce the end of the file".into()));
                }
                next_mode = nm;
                outchunk = chunk;
                self.lz77.dic_register(&outchunk);
            } else if mode.mode == MODE_PIC {
                let (chunk, nm) = self.pic.read(&mut bs, filesize - produced)?;
                next_mode = nm;
                outchunk = chunk;
                self.lz77.dic_register(&outchunk);
            } else {
                return Err(AceError::Corrupted(format!("unknown mode: mode ?({})", mode.mode)));
            }
            produced += outchunk.len() as u64;
            out.append(&mut outchunk);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------------------------
// headers

const MAGIC: &[u8] = b"**ACE**";

const TYPE_MAIN: u8 = 0;
const TYPE_FILE32: u8 = 1;
const TYPE_RECOVERY32: u8 = 2;
const TYPE_FILE64: u8 = 3;
const TYPE_RECOVERY64A: u8 = 4;
const TYPE_RECOVERY64B: u8 = 5;

const FLAG_ADDSIZE: u16 = 1 << 0;
const FLAG_COMMENT: u16 = 1 << 1;
const FLAG_64BIT: u16 = 1 << 2;
const FLAG_NTSECURITY: u16 = 1 << 10;
const FLAG_MULTIVOLUME: u16 = 1 << 11;
const FLAG_ADVERT: u16 = 1 << 12;
const FLAG_CONTPREV: u16 = 1 << 12;
const FLAG_CONTNEXT: u16 = 1 << 13;
const FLAG_PASSWORD: u16 = 1 << 14;
const FLAG_SOLID: u16 = 1 << 15;

const ATTR_DIRECTORY: u32 = 0x10;

/// The search of the Python module for the main header covers this many bytes.
const SEARCH: usize = 524288;

struct MainHeader {
    flags: u16,
    volume: u8,
}

struct FileHeader {
    flags: u16,
    packsize: u64,
    origsize: u64,
    datetime: u32,
    attribs: u32,
    crc32: u32,
    comptype: u8,
    params: u16,
    filename: Vec<u8>,
    comment: Vec<u8>,
    dataoffset: u64,
}

fn truncated<T>() -> R<T> {
    corrupted("truncated header")
}

fn u16_at(buffer: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(buffer[offset..offset + 2].try_into().unwrap())
}

fn u32_at(buffer: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buffer[offset..offset + 4].try_into().unwrap())
}

fn u64_at(buffer: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(buffer[offset..offset + 8].try_into().unwrap())
}

/// `ace_crc16`: the lower half of a CRC-32 that is not inverted at the end.
fn ace_crc16(data: &[u8]) -> u16 {
    ((crc32fast::hash(data) ^ 0xFFFF_FFFF) & 0xFFFF) as u16
}

/// `AceVolume`: the headers of the archive.
struct Volume<'a> {
    file: File<'a>,
    main_header: Option<MainHeader>,
    file_headers: Vec<FileHeader>,
}

impl<'a> Volume<'a> {
    /// `_parse_headers`.
    fn parse_headers(&mut self) -> R<()> {
        let data = self.file.data;
        let mut found_at_start = false;
        if data.len() >= 14 && &data[7..14] == MAGIC {
            self.file.seek(0);
            match self.parse_header() {
                Ok(()) => found_at_start = true,
                Err(AceError::Corrupted(_)) => {}
                Err(error) => return Err(error),
            }
        }
        if !found_at_start {
            let buffer = &data[..data.len().min(SEARCH)];
            let mut magicpos = 7;
            loop {
                let from = magicpos + 1;
                let found = if from <= buffer.len() { crate::structures::find(&buffer[from..], MAGIC, 0) } else { None };
                let Some(found) = found else {
                    return Err(AceError::MainHeaderNotFound(format!("no ACE header within first {} bytes", SEARCH)));
                };
                magicpos = from + found;
                self.file.seek(magicpos as u64 - 7);
                match self.parse_header() {
                    Ok(()) => break,
                    Err(AceError::Corrupted(_)) => continue,
                    Err(error) => return Err(error),
                }
            }
        }
        while self.file.cursor < data.len() {
            self.parse_header()?;
        }
        Ok(())
    }

    /// `_parse_header`: parses the header at the position of the file.
    fn parse_header(&mut self) -> R<()> {
        let head = self.file.read(4);
        if head.len() < 4 {
            return truncated();
        }
        let hcrc = u16_at(head, 0);
        let hsize = u16_at(head, 2) as u64;
        let buf = self.file.read(hsize);
        if (buf.len() as u64) < hsize {
            return truncated();
        }
        if ace_crc16(buf) != hcrc {
            return corrupted("header CRC failed");
        }
        if buf.len() < 3 {
            return Err(AceError::Struct("unpack requires a buffer of 3 bytes".into()));
        }
        let htype = buf[0];
        let hflags = u16_at(buf, 1);
        let flag = |flag: u16| hflags & flag == flag;
        let mut i = 3;
        if htype == TYPE_MAIN {
            if flag(FLAG_ADDSIZE) {
                return corrupted("main header has addsize > 0");
            }
            if buf.len() < 10 || &buf[3..10] != MAGIC {
                return corrupted("main header without magic");
            }
            if buf.len() < 18 {
                return Err(AceError::Struct("unpack requires a buffer of 8 bytes".into()));
            }
            let volume = buf[13];
            i = 26;
            if flag(FLAG_ADVERT) {
                if i + 1 > buf.len() {
                    return truncated();
                }
                let avsz = buf[i] as usize;
                i += 1;
                if i + avsz > buf.len() {
                    return truncated();
                }
                i += avsz;
            }
            if flag(FLAG_COMMENT) {
                if i + 2 > buf.len() {
                    return truncated();
                }
                let cmsz = u16_at(buf, i) as usize;
                i += 2;
                if i + cmsz > buf.len() {
                    return truncated();
                }
                decompress_comment(&buf[i..i + cmsz])?;
            }
            if self.main_header.is_some() {
                return corrupted("multiple main headers");
            }
            self.main_header = Some(MainHeader { flags: hflags, volume });
        } else if htype == TYPE_FILE32 || htype == TYPE_FILE64 {
            if !flag(FLAG_ADDSIZE) {
                return corrupted("file header with addsize == 0");
            }
            let (packsize, origsize);
            if flag(FLAG_64BIT) {
                if htype != TYPE_FILE64 {
                    return corrupted("64 bit flag in 32 bit header");
                }
                if i + 16 > buf.len() {
                    return truncated();
                }
                packsize = u64_at(buf, i);
                origsize = u64_at(buf, i + 8);
                i += 16;
            } else {
                if htype != TYPE_FILE32 {
                    return corrupted("32 bit flag in 64 bit header");
                }
                if i + 8 > buf.len() {
                    return truncated();
                }
                packsize = u32_at(buf, i) as u64;
                origsize = u32_at(buf, i + 4) as u64;
                i += 8;
            }
            if i + 20 > buf.len() {
                return truncated();
            }
            let datetime = u32_at(buf, i);
            let attribs = u32_at(buf, i + 4);
            let crc32 = u32_at(buf, i + 8);
            let comptype = buf[i + 12];
            let params = u16_at(buf, i + 14);
            let fnsz = u16_at(buf, i + 18) as usize;
            i += 20;
            if i + fnsz > buf.len() {
                return truncated();
            }
            let filename = buf[i..i + fnsz].to_vec();
            i += fnsz;
            let mut comment = Vec::new();
            if flag(FLAG_COMMENT) {
                if i + 2 > buf.len() {
                    return truncated();
                }
                let cmsz = u16_at(buf, i) as usize;
                i += 2;
                if i + cmsz > buf.len() {
                    return truncated();
                }
                comment = decompress_comment(&buf[i..i + cmsz])?;
                i += cmsz;
            }
            if flag(FLAG_NTSECURITY) {
                if i + 2 > buf.len() {
                    return truncated();
                }
                let nssz = u16_at(buf, i) as usize;
                i += 2;
                if i + nssz > buf.len() {
                    return truncated();
                }
            }
            let dataoffset = self.file.cursor as u64;
            self.file_headers.push(FileHeader {
                flags: hflags,
                packsize,
                origsize,
                datetime,
                attribs,
                crc32,
                comptype,
                params,
                filename,
                comment,
                dataoffset,
            });
            self.file.skip(packsize);
        } else if htype == TYPE_RECOVERY32 || htype == TYPE_RECOVERY64A || htype == TYPE_RECOVERY64B {
            if !flag(FLAG_ADDSIZE) {
                return corrupted("recovery header with addsize == 0");
            }
            if flag(FLAG_64BIT) && htype == TYPE_RECOVERY32 {
                return corrupted("64 bit flag in 32 bit header");
            }
            if !flag(FLAG_64BIT) && htype != TYPE_RECOVERY32 {
                return corrupted("32 bit flag in 64 bit header");
            }
            let rcvrsize;
            if flag(FLAG_64BIT) {
                if i + 23 > buf.len() {
                    return truncated();
                }
                rcvrsize = u64_at(buf, i);
                i += 23;
            } else {
                if i + 15 > buf.len() {
                    return truncated();
                }
                rcvrsize = u32_at(buf, i) as u64;
                i += 15;
            }
            let rest = if htype == TYPE_RECOVERY64B { 8 } else { 10 };
            if i + rest > buf.len() {
                return truncated();
            }
            self.file.skip(rcvrsize);
        } else {
            let mut addsz = 0;
            if flag(FLAG_ADDSIZE) {
                if flag(FLAG_64BIT) {
                    if i + 8 > buf.len() {
                        return truncated();
                    }
                    addsz = u64_at(buf, i);
                } else {
                    if i + 4 > buf.len() {
                        return truncated();
                    }
                    addsz = u32_at(buf, i) as u64;
                }
            }
            self.file.skip(addsz);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// members

/// `AceMember._sanitize_filename` on Windows, where the reference implementation runs: the
/// result is a relative path that is separated by backslashes.
pub fn sanitize_filename(filename: &[u8]) -> String {
    let filename = String::from_utf8_lossy(filename);
    let filename = match filename.find('\0') {
        Some(end) => &filename[..end],
        None => &filename[..],
    };
    let filename: String = filename
        .chars()
        .map(|c| if c == '/' { '\\' } else { c })
        .filter(|c| !matches!(c, ':' | '<' | '>' | '"' | '?' | '*' | '|' | '\u{1}'..='\u{1f}'))
        .collect();
    let filename = normpath(&filename);
    // re.sub(r'(^|\\)(?:\.\.(?:\\|$))+', r'\1', filename)
    let bytes = filename.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let dots = |from: usize| -> usize {
        let mut end = from;
        loop {
            if !bytes[end..].starts_with(b"..") {
                break;
            }
            if bytes.get(end + 2) == Some(&b'\\') {
                end += 3;
            } else if end + 2 == bytes.len() {
                end += 2;
                break;
            } else {
                break;
            }
        }
        end
    };
    let mut i = 0;
    while i < bytes.len() {
        if i == 0 {
            let end = dots(0);
            if end > 0 {
                i = end;
                continue;
            }
        }
        if bytes[i] == b'\\' {
            let end = dots(i + 1);
            if end > i + 1 {
                out.push(b'\\');
                i = end;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    let filename = String::from_utf8_lossy(&out).into_owned();
    let filename = filename.trim_start_matches('\\');
    const RESERVED_NAMES: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1",
        "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED_NAMES.contains(&filename) {
        return format!("_{}", filename);
    }
    filename.to_string()
}

/// `ntpath.normpath` for a path without slashes and colons.
fn normpath(path: &str) -> String {
    let (drive, root, rest) = if let Some(tail) = path.strip_prefix("\\\\") {
        let split = tail.find('\\').and_then(|first| tail[first + 1..].find('\\').map(|second| 2 + first + 1 + second));
        match split {
            Some(index) => (&path[..index], &path[index..index + 1], &path[index + 1..]),
            None => (path, "", ""),
        }
    } else if path.starts_with('\\') {
        ("", &path[..1], &path[1..])
    } else {
        ("", "", path)
    };
    let mut comps: Vec<&str> = rest.split('\\').collect();
    let mut i = 0;
    while i < comps.len() {
        if comps[i].is_empty() || comps[i] == "." {
            comps.remove(i);
        } else if comps[i] == ".." {
            if i > 0 && comps[i - 1] != ".." {
                comps.drain(i - 1..i + 1);
                i -= 1;
            } else if i == 0 && !root.is_empty() {
                comps.remove(i);
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    if drive.is_empty() && root.is_empty() && comps.is_empty() {
        comps.push(".");
    }
    format!("{}{}{}", drive, root, comps.join("\\"))
}

/// `AceMember`: what the unit shows of a member, and what reading it requires.
pub struct Member {
    pub filename: String,
    pub comment: String,
    /// Year, month, day, hour, minute and second of the time stamp.
    pub datetime: (i64, u32, u32, u32, u32, u32),
    attribs: u32,
    crc32: u32,
    comptype: u8,
    dicsize: usize,
    size: u64,
    encrypted: bool,
    source: Source,
}

/// `_dt_fromdos`: a time stamp that is not valid is the first of January 1980.
fn dt_fromdos(dosdt: u32) -> (i64, u32, u32, u32, u32, u32) {
    let year = ((dosdt >> 25) & 0x7F) as i64 + 1980;
    let month = (dosdt >> 21) & 0x0F;
    let day = (dosdt >> 16) & 0x1F;
    let hour = (dosdt >> 11) & 0x1F;
    let minute = (dosdt >> 5) & 0x3F;
    let second = (dosdt & 0x1F) * 2;
    let valid = (1..=12).contains(&month)
        && day >= 1
        && day <= crate::extract::date::days_in_month(year, month)
        && hour < 24
        && minute < 60
        && second < 60;
    if valid {
        (year, month, day, hour, minute, second)
    } else {
        (1980, 1, 1, 0, 0, 0)
    }
}

/// `AceArchive` for an archive of one volume that is held in memory.
pub struct Archive<'a> {
    file: File<'a>,
    pub members: Vec<Member>,
    solid: bool,
    multivolume: bool,
    volume: u8,
    next_read_idx: usize,
    ace: Ace,
}

impl<'a> Archive<'a> {
    /// `acefile.open`.
    pub fn open(data: &'a [u8]) -> R<Archive<'a>> {
        let mut volume = Volume { file: File { data, cursor: 0 }, main_header: None, file_headers: Vec::new() };
        volume.parse_headers()?;
        let Some(main) = volume.main_header else {
            return corrupted("no main header");
        };
        let mut file = volume.file;
        let mut members: Vec<Member> = Vec::new();
        let mut headers: Vec<FileHeader> = Vec::new();
        let mut segments: Vec<Segment> = Vec::new();
        for header in volume.file_headers {
            let contprev = header.flags & FLAG_CONTPREV == FLAG_CONTPREV;
            if headers.is_empty() {
                if contprev {
                    if !members.is_empty() {
                        return Err(AceError::MultiVolume("incomplete file".into()));
                    }
                    continue;
                }
            } else {
                if !contprev {
                    return Err(AceError::MultiVolume("unexpected new file".into()));
                }
                if header.filename != headers[headers.len() - 1].filename {
                    return Err(AceError::MultiVolume("filename mismatch".into()));
                }
            }
            let segment = Segment { base: header.dataoffset, eof: header.dataoffset.saturating_add(header.packsize) };
            // The constructor of `FileSegmentIO` moves to the start of the segment.
            segment.seek_set(&mut file, 0)?;
            segments.push(segment);
            let contnext = header.flags & FLAG_CONTNEXT == FLAG_CONTNEXT;
            headers.push(header);
            if !contnext {
                let source = if segments.len() > 1 {
                    Source::Multi(Multi::new(std::mem::take(&mut segments), &mut file)?)
                } else {
                    Source::Segment(segments.remove(0))
                };
                let first = &headers[0];
                let mut filename = sanitize_filename(&first.filename);
                if filename.is_empty() {
                    filename = format!("file{:04}", members.len());
                }
                members.push(Member {
                    filename,
                    comment: String::from_utf8_lossy(&first.comment).into_owned(),
                    datetime: dt_fromdos(first.datetime),
                    attribs: first.attribs,
                    crc32: headers[headers.len() - 1].crc32,
                    comptype: first.comptype,
                    dicsize: 1 << ((first.params & 15) + 10),
                    size: first.origsize,
                    encrypted: first.flags & FLAG_PASSWORD == FLAG_PASSWORD,
                    source,
                });
                headers.clear();
                segments.clear();
            }
        }
        Ok(Archive {
            file,
            members,
            solid: main.flags & FLAG_SOLID == FLAG_SOLID,
            multivolume: main.flags & FLAG_MULTIVOLUME == FLAG_MULTIVOLUME,
            volume: main.volume,
            next_read_idx: 0,
            ace: Ace::new(),
        })
    }

    /// `AceArchive.test`.
    fn test(&mut self, index: usize) -> R<bool> {
        match self.read(index, b"") {
            Ok(_) => Ok(true),
            Err(error @ AceError::Encrypted(_)) => Err(error),
            Err(error) if error.is_ace() => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// `AceArchive.read`: the data of the member with the given index.
    pub fn read(&mut self, index: usize, password: &[u8]) -> R<Vec<u8>> {
        if self.solid && self.multivolume && self.volume > 0 {
            return Err(AceError::MultiVolume("need first volume".into()));
        }
        if self.solid && self.next_read_idx != index {
            let restart = if self.next_read_idx < index {
                self.next_read_idx
            } else {
                self.next_read_idx = 0;
                0
            };
            for previous in restart..index {
                if !self.test(previous)? {
                    return corrupted("failed to restore solid state");
                }
            }
        }
        let member = &mut self.members[index];
        let mut out = Vec::new();
        if member.attribs & ATTR_DIRECTORY == 0 && member.size > 0 {
            member.source.seek_start(&mut self.file)?;
            let mut plain;
            let mut encrypted;
            let reader: &mut dyn Reader = if member.encrypted {
                if password.is_empty() {
                    return Err(AceError::Encrypted("need password".into()));
                }
                encrypted = EncryptedReader::new(&mut member.source, &mut self.file, AceBlowfish::new(password))?;
                &mut encrypted
            } else {
                plain = PlainReader { source: &mut member.source, file: &mut self.file };
                &mut plain
            };
            let result = match member.comptype {
                COMP_STORED => self.ace.decompress_stored(reader, member.size, member.dicsize),
                COMP_LZ77 => self.ace.decompress_lz77(reader, member.size, member.dicsize),
                COMP_BLOCKED => self.ace.decompress_blocked(reader, member.size, member.dicsize),
                other => return Err(AceError::UnknownMethod(format!("method {} unknown", other))),
            };
            let wrong = || AceError::Encrypted("wrong password or corrupted".into());
            out = match result {
                Ok(data) => data,
                Err(AceError::Value(_)) if member.encrypted => return Err(wrong()),
                Err(AceError::Value(_)) => return corrupted("ValueError during decomp"),
                Err(AceError::Corrupted(_)) if member.encrypted => return Err(wrong()),
                Err(error) => return Err(error),
            };
            if crc32fast::hash(&out) ^ 0xFFFF_FFFF != member.crc32 {
                if member.encrypted {
                    return Err(wrong());
                }
                return corrupted("CRC mismatch");
            }
        }
        self.next_read_idx += 1;
        Ok(out)
    }
}
