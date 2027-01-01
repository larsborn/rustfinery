//! Decompression of the setup streams and of the file chunks, with what the decompressors of
//! Python return for truncated and damaged data.
//!
//! The reference decodes chunks in pieces of 1 MiB (`decompress_pieces`, `inflate_pieces`), and a
//! decompressor that fails loses the output of the call that failed. Here, a chunk is decoded at
//! once and a failure keeps the output up to the last complete MiB, which is the same for every
//! chunk that decodes to less than 1 MiB before the failure.

use crate::error::{Error, Result};
use crate::units::compression::zl::{Inflater, Outcome};
use crate::units::formats::archive::seven::lzma::{decode_lzma1, decode_lzma2, LzmaError};

pub const PIECE: usize = 0x100000;

/// `parse_lzma_properties(data, 1)`: (lc, lp, pb, dict_size).
pub fn lzma1_properties(data: &[u8]) -> Result<(u32, u32, u32, u64)> {
    let pv = *data.first().ok_or_else(|| Error::Index("index out of range".into()))? as u32;
    let mut ds = 0u64;
    for (k, b) in data.iter().skip(1).take(4).enumerate() {
        ds |= (*b as u64) << (8 * k);
    }
    let (rest, lc) = (pv / 9, pv % 9);
    let (pb, lp) = (rest / 5, rest % 5);
    if !(lc <= 8 && lp <= 4 && pb <= 4) {
        return Err(Error::Value(format!("Invalid LZMA1 properties lc={} lp={} pb={}.", lc, lp, pb)));
    }
    Ok((lc, lp, pb, ds))
}

/// `parse_lzma_properties(data, 2)`: the dictionary size.
pub fn lzma2_properties(data: &[u8]) -> Result<u64> {
    let pv = *data.first().ok_or_else(|| Error::Index("index out of range".into()))? as u64;
    if pv > 40 {
        return Err(Error::Value(format!("Invalid LZMA2 encoded dictionary size pv={}", pv)));
    }
    let (ph, pl) = (pv / 2, pv % 2);
    Ok(if pv == 40 { 0xFFFF_FFFF } else { (pl + 2) << (ph + 11) })
}

fn lzma_error(e: LzmaError) -> Error {
    Error::Value(e.message().to_string())
}

/// A decoded chunk: the output and the error at its end, if decoding failed.
pub struct Decoded {
    pub data: Vec<u8>,
    pub error: Option<Error>,
}

impl Decoded {
    fn ok(data: Vec<u8>) -> Decoded {
        Decoded { data, error: None }
    }

    fn failed(mut data: Vec<u8>, error: Error) -> Decoded {
        data.truncate(data.len() / PIECE * PIECE);
        Decoded { data, error: Some(error) }
    }
}

/// `inflate_pieces`: a zlib stream; the output ends where the stream or the data ends.
pub fn inflate(data: &[u8]) -> Decoded {
    let mut zl = Inflater::new(data, 15);
    let mut position = 0usize;
    let mut kept = 0usize;
    loop {
        if zl.eof() {
            break;
        }
        if position >= data.len() {
            break;
        }
        let next = (position + PIECE).min(data.len());
        match zl.feed(next) {
            Ok(Outcome::Eof) => {
                kept = zl.out.len();
                break;
            }
            Ok(Outcome::More) => {
                kept = zl.out.len();
                position = next;
            }
            Err(message) => {
                let mut out = std::mem::take(&mut zl.out);
                out.truncate(kept);
                return Decoded { data: out, error: Some(Error::Value(format!("Error -3 while decompressing data: {}", message))) };
            }
        }
    }
    let _ = kept;
    Decoded::ok(std::mem::take(&mut zl.out))
}

/// `zlib.decompressobj()` fed with the whole data: the stream of the setup data.
pub fn inflate_all(data: &[u8]) -> Result<Vec<u8>> {
    let mut zl = Inflater::new(data, 15);
    match zl.feed(data.len()) {
        Ok(_) => Ok(std::mem::take(&mut zl.out)),
        Err(message) => Err(Error::Value(format!("Error -3 while decompressing data: {}", message))),
    }
}

/// A raw LZMA1 stream after its 5 bytes of properties.
pub fn lzma1(props: (u32, u32, u32, u64), data: &[u8]) -> Decoded {
    let (lc, lp, pb, ds) = props;
    match decode_lzma1(lc, lp, pb, ds, data, usize::MAX) {
        Ok(out) => Decoded::ok(out),
        Err(e) => Decoded::failed(Vec::new(), lzma_error(e)),
    }
}

/// A raw LZMA2 stream after its byte of properties.
pub fn lzma2(dict_size: u64, data: &[u8]) -> Decoded {
    match decode_lzma2(dict_size, data, usize::MAX) {
        Ok(out) => Decoded::ok(out),
        Err(e) => Decoded::failed(Vec::new(), lzma_error(e)),
    }
}

/// `decompress_pieces(bz2.BZ2Decompressor(), data)`: one stream; the output ends where the stream
/// or the data ends, and damaged data is an error after the blocks before it.
pub fn bzip2(data: &[u8]) -> Decoded {
    use super::bzip2::{decompress_partial, Stop};
    match decompress_partial(data) {
        (out, None) | (out, Some(Stop::Eof)) => Decoded::ok(out),
        (out, Some(Stop::Data)) => Decoded::failed(out, Error::Io("Invalid data stream".into())),
    }
}

/// The LZMA1 stream of the setup data: `LZMADecompressor` fed with all blocks.
pub fn lzma1_all(props: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let p = lzma1_properties(props)?;
    let (lc, lp, pb, ds) = p;
    decode_lzma1(lc, lp, pb, ds, data, usize::MAX).map_err(lzma_error)
}
