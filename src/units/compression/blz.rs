use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const SIGNATURE: u32 = 0x626C_7A1A;

/// BriefLZ compression and decompression.
#[derive(Default)]
pub struct Blz;

/// The failures of the reference by the exception class that decides how they are handled.
enum Failure {
    /// A `ValueError` that is not a partial result.
    Value(String),
    /// A `RefineryPartialResult`.
    Partial(String, Vec<u8>),
    /// Any other exception.
    Other(Error),
}

impl Failure {
    fn into_error(self) -> Error {
        match self {
            Failure::Value(message) => Error::Value(message),
            Failure::Partial(message, partial) => Error::Partial { message, partial },
            Failure::Other(error) => error,
        }
    }
}

fn eof(size: usize, got: usize) -> Failure {
    Failure::Other(Error::Value(format!(
        "Unexpected end of buffer; attempted to read {} bytes, but got only {}.",
        size, got
    )))
}

struct Decoder<'a> {
    src: &'a [u8],
    pos: usize,
    dst: Vec<u8>,
}

struct BitReader<'a> {
    src: &'a [u8],
    pos: usize,
    bitcount: u32,
    bitstore: u16,
}

impl BitReader<'_> {
    fn readbit(&mut self) -> std::result::Result<u32, String> {
        if self.bitcount == 0 {
            if self.pos + 1 >= self.src.len() {
                return Err("unexpected end of input during bit read".into());
            }
            self.bitstore = self.src[self.pos] as u16 | (self.src[self.pos + 1] as u16) << 8;
            self.pos += 2;
            self.bitcount = 15;
        } else {
            self.bitcount -= 1;
        }
        Ok(((self.bitstore >> self.bitcount) & 1) as u32)
    }

    fn readint(&mut self) -> std::result::Result<u32, String> {
        let mut result = 2 + self.readbit()?;
        while self.readbit()? != 0 {
            result = (result << 1) | self.readbit()?;
        }
        Ok(result)
    }
}

enum ChunkFailure {
    /// An `EOFError` or a `ValueError`.
    Data(String),
    Memory,
}

/// A port of `refinery.lib.fast.blz.blz_decompress_chunk`.
fn decompress_chunk(
    src: &[u8],
    verbatim_offset: usize,
    size: u32,
    prefix: &[u8],
) -> std::result::Result<(Vec<u8>, usize), ChunkFailure> {
    let mut r = BitReader { src, pos: verbatim_offset + 1, bitcount: 0, bitstore: 0 };
    let mut out: Vec<u8> = Vec::new();
    // PYTHON_BUGS.md: the verbatim byte is read without a bounds check. At the end of the data,
    // this reads the terminating zero byte of the bytes object.
    out.push(src.get(verbatim_offset).copied().unwrap_or(0));
    let mut decompressed: u64 = 1;
    while decompressed < size as u64 {
        if r.readbit().map_err(ChunkFailure::Data)? != 0 {
            let length = r.readint().map_err(ChunkFailure::Data)?.wrapping_add(2);
            let sector = r.readint().map_err(ChunkFailure::Data)?.wrapping_sub(2);
            if r.pos >= src.len() {
                return Err(ChunkFailure::Data("unexpected end of input reading offset byte".into()));
            }
            let offset = src[r.pos] as u32 + 1;
            r.pos += 1;
            let delta = offset.wrapping_add(sector.wrapping_mul(0x100));
            let available = prefix.len() + out.len();
            if delta as usize > available {
                return Err(ChunkFailure::Data(format!(
                    "Requested rewind by 0x{:08X} bytes with only 0x{:08X} bytes in output buffer.",
                    delta, available
                )));
            }
            if length > 0x7FFF_FFFF {
                return Err(ChunkFailure::Memory);
            }
            if length > 0 && delta == 0 {
                return Err(ChunkFailure::Data("zero-length copy in replay".into()));
            }
            let mut position = available - delta as usize;
            for _ in 0..length {
                let b = if position < prefix.len() { prefix[position] } else { out[position - prefix.len()] };
                out.push(b);
                position += 1;
            }
            decompressed += length as u64;
        } else {
            if r.pos >= src.len() {
                return Err(ChunkFailure::Data("unexpected end of input reading literal".into()));
            }
            out.push(src[r.pos]);
            r.pos += 1;
            decompressed += 1;
        }
    }
    Ok((out, r.pos))
}

impl Decoder<'_> {
    fn chunk(&mut self, size: u64) -> std::result::Result<(), Failure> {
        let Ok(size) = u32::try_from(size) else {
            return Err(Failure::Other(Error::Overflow("value too large to convert to uint32_t".into())));
        };
        match decompress_chunk(self.src, self.pos, size, &self.dst) {
            Ok((result, pos)) => {
                self.pos = pos;
                self.dst.extend_from_slice(&result);
                Ok(())
            }
            Err(ChunkFailure::Data(message)) => Err(Failure::Partial(message, self.dst.clone())),
            Err(ChunkFailure::Memory) => Err(Failure::Other(Error::Value("out of memory".into()))),
        }
    }

    fn decompress(&mut self) -> std::result::Result<(), Failure> {
        if self.src.len() < 24 {
            return Err(eof(24, self.src.len()));
        }
        let field = |k: usize| u32::from_be_bytes([self.src[k], self.src[k + 1], self.src[k + 2], self.src[k + 3]]);
        let signature = field(0);
        let version = field(4);
        let dst_count = field(16);
        if signature != SIGNATURE {
            return Err(Failure::Value(format!("Invalid BriefLZ signature: {:08X}, should be 626C7A1A.", signature)));
        }
        if version > 10 {
            return Err(Failure::Value(format!("Invalid version number {}, should be less than 10.", version)));
        }
        self.pos = 24;
        // The checksums in the header are only compared to print warnings.
        self.chunk(dst_count as u64)
    }

    fn decompress_modded(&mut self) -> std::result::Result<(), Failure> {
        if self.src.len() < 16 {
            return Err(eof(8, self.src.len().saturating_sub(8)));
        }
        if self.src.len() < 24 {
            return Err(eof(8, self.src.len() - 16));
        }
        let field = |k: usize| u64::from_le_bytes(self.src[k..k + 8].try_into().unwrap());
        let total_size = field(8);
        let chunk_size = field(16);
        self.pos = 24;
        let mut remaining = total_size;
        if chunk_size == 0 {
            return Err(Failure::Value("The chunk size of the modified BriefLZ header is zero.".into()));
        }
        while remaining > chunk_size {
            self.chunk(chunk_size)?;
            remaining -= chunk_size;
        }
        self.chunk(remaining)
    }
}

/// A port of `refinery.lib.suffixtree.SuffixTree`, which is built with the algorithm of Ukkonen.
struct SuffixTree {
    nodes: Vec<Node>,
}

struct Node {
    start: i64,
    /// The end of the edge; `None` for a leaf, which ends where the data ends.
    end: Option<i64>,
    link: usize,
    children: Vec<(u8, usize)>,
}

const ROOT: usize = 0;

impl SuffixTree {
    fn child(&self, node: usize, key: u8) -> Option<usize> {
        self.nodes[node].children.iter().find(|(k, _)| *k == key).map(|(_, n)| *n)
    }

    fn set_child(&mut self, node: usize, key: u8, child: usize) {
        let children = &mut self.nodes[node].children;
        match children.iter_mut().find(|(k, _)| *k == key) {
            Some(entry) => entry.1 = child,
            None => children.push((key, child)),
        }
    }

    fn add(&mut self, start: i64, end: Option<i64>) -> usize {
        self.nodes.push(Node { start, end, link: ROOT, children: Vec::new() });
        self.nodes.len() - 1
    }

    fn new(data: &[u8]) -> Self {
        let mut tree = SuffixTree { nodes: Vec::with_capacity(2 * data.len() + 1) };
        tree.add(-1, Some(-1));
        let mut half: Option<usize>;
        let mut node = ROOT;
        let mut end = 0usize;
        let mut suffix_left = 0usize;
        let mut length_left = 0usize;
        for cursor in 0..data.len() {
            suffix_left += 1;
            half = None;
            while suffix_left > 0 {
                if length_left == 0 {
                    end = cursor;
                }
                if let Some(bridge) = tree.child(node, data[end]) {
                    let bridge_start = tree.nodes[bridge].start as usize;
                    let bridge_end = tree.nodes[bridge].end.unwrap_or(cursor as i64);
                    let length = (bridge_end - bridge_start as i64 + 1) as usize;
                    if length_left >= length {
                        node = bridge;
                        end += length;
                        length_left -= length;
                        continue;
                    }
                    if data[bridge_start + length_left] == data[cursor] {
                        if let Some(h) = half {
                            if node != ROOT {
                                tree.nodes[h].link = node;
                            }
                        }
                        length_left += 1;
                        break;
                    }
                    let split = tree.add(bridge_start as i64, Some((bridge_start + length_left) as i64 - 1));
                    tree.set_child(node, data[end], split);
                    let leaf = tree.add(cursor as i64, None);
                    tree.set_child(split, data[cursor], leaf);
                    tree.nodes[bridge].start += length_left as i64;
                    tree.set_child(split, data[bridge_start + length_left], bridge);
                    if let Some(h) = half {
                        tree.nodes[h].link = split;
                    }
                    half = Some(split);
                } else {
                    let leaf = tree.add(cursor as i64, None);
                    tree.set_child(node, data[end], leaf);
                    if let Some(h) = half {
                        tree.nodes[h].link = node;
                        half = None;
                    }
                }
                suffix_left -= 1;
                if node != ROOT {
                    node = tree.nodes[node].link;
                } else if length_left > 0 {
                    length_left -= 1;
                    end = cursor + 1 - suffix_left;
                }
            }
        }
        tree
    }
}

struct Encoder {
    bitstore: u128,
    bitcount: u32,
}

impl Encoder {
    /// Writes an integer to the bit stream.
    fn writeint(&mut self, n: u64) {
        let nbits = 64 - n.leading_zeros();
        // The highest bit is implicitly assumed:
        let n = n ^ (1 << (nbits - 1));
        let mut remaining = nbits - 2;
        while remaining > 0 {
            remaining -= 1;
            self.bitstore <<= 2;
            self.bitcount += 2;
            self.bitstore |= (((n >> remaining) & 3) | 1) as u128;
        }
        self.bitstore <<= 2;
        self.bitcount += 2;
        self.bitstore |= ((n & 1) << 1) as u128;
    }
}

fn compress(src: &[u8]) -> Result<Vec<u8>> {
    if src.is_empty() {
        return Err(Error::Value("Unexpected end of buffer; attempted to read 1 bytes, but got only 0.".into()));
    }
    let tree = SuffixTree::new(src);
    let mut e = Encoder { bitstore: 0, bitcount: 0 };
    let mut buffer: Vec<u8> = Vec::new();
    let mut dst: Vec<u8> = vec![0u8; 24];
    dst.push(src[0]);
    let mut remaining = src.len() - 1;
    let last = src.len() as i64 - 1;
    loop {
        let cursor = src.len() - remaining;
        let rest = &src[cursor..];
        if e.bitcount >= 0x10 {
            let block_count = e.bitcount / 0x10;
            e.bitcount %= 0x10;
            let info_channel = e.bitstore >> e.bitcount;
            e.bitstore ^= info_channel << e.bitcount;
            // The blocks of 16 bits are written from top to bottom, each one in little-endian.
            let mut info: Vec<u8> = Vec::with_capacity(2 * block_count as usize);
            for k in (0..block_count).rev() {
                let block = (info_channel >> (16 * k)) as u16;
                info.extend_from_slice(&block.to_le_bytes());
            }
            dst.extend_from_slice(&info[..2]);
            let tail = buffer.pop();
            dst.extend_from_slice(&buffer);
            dst.extend_from_slice(&info[2..]);
            buffer.clear();
            if let Some(tail) = tail {
                if e.bitcount != 0 {
                    buffer.push(tail);
                } else {
                    dst.push(tail);
                }
            }
        }
        if remaining as u64 + (e.bitcount as u64) < 0x10 {
            if !rest.is_empty() || !buffer.is_empty() {
                e.bitstore <<= 0x10 - e.bitcount;
                dst.extend_from_slice(&(e.bitstore as u16).to_le_bytes());
                dst.extend_from_slice(&buffer);
                dst.extend_from_slice(rest);
            } else if e.bitcount != 0 {
                return Err(Error::Value("Bitbuffer Overflow".into()));
            }
            break;
        }
        let mut node = ROOT;
        let mut length: i64 = 0;
        let mut offset: i64 = 0;
        while !tree.nodes[node].children.is_empty() && (length as usize) < rest.len() {
            let Some(child) = tree.child(node, rest[length as usize]) else { break };
            node = child;
            if tree.nodes[node].start >= cursor as i64 {
                break;
            }
            offset = tree.nodes[node].start - length;
            length = tree.nodes[node].end.unwrap_or(last) + 1 - offset;
        }
        let length = (remaining as i64).min(length);
        e.bitcount += 1;
        e.bitstore <<= 1;
        if length < 4 {
            buffer.push(rest[0]);
            remaining -= 1;
            continue;
        }
        let distance = (cursor as i64 - offset - 1) as u64;
        e.bitstore |= 1;
        buffer.push(distance as u8);
        e.writeint(length as u64 - 2);
        e.writeint(distance / 0x100 + 2);
        remaining -= length as usize;
    }
    let payload = &dst[24..];
    let mut header = Vec::with_capacity(24);
    for field in [
        SIGNATURE,
        1,
        payload.len() as u32,
        crc32fast::hash(payload),
        src.len() as u32,
        crc32fast::hash(src),
    ] {
        header.extend_from_slice(&field.to_be_bytes());
    }
    dst[..24].copy_from_slice(&header);
    Ok(dst)
}

impl Unit for Blz {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mut decoder = Decoder { src: &data.data, pos: 0, dst: Vec::new() };
        let partial = match decoder.decompress() {
            Ok(()) => {
                out.emit(decoder.dst);
                return Ok(());
            }
            Err(Failure::Value(_)) => None,
            Err(Failure::Partial(message, partial)) => Some((message, partial)),
            Err(Failure::Other(error)) => return Err(error),
        };
        // Reverting to modified BriefLZ after a decompression error.
        decoder.pos = 0;
        decoder.dst.clear();
        match decoder.decompress_modded() {
            Ok(()) => {
                out.emit(decoder.dst);
                Ok(())
            }
            Err(Failure::Partial(message, partial)) => Err(Error::Partial { message, partial }),
            Err(other) => match partial {
                None => Err(other.into_error()),
                Some((message, partial)) => Err(Error::Partial { message, partial }),
            },
        }
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(compress(&data.data)?);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"\x62\x6C\x7A\x1A"))
    }
}
