use super::common_a::{BitBuffered, Output, Reader};
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    B,
    D,
    E,
}

/// Lengths are unbounded integers in the reference; nothing this long can be replayed.
const LENGTH_LIMIT: u64 = 1 << 40;

fn too_long() -> Error {
    Error::Value("the match length is too large".into())
}

fn decompress(kind: Kind, src: Reader, dst: &mut Output, bits: i64) -> Result<()> {
    let mut bb = BitBuffered::new(src, bits);
    // Offsets are unbounded integers in the reference. They are computed modulo 2^128 here,
    // which keeps the low bits exact for the end marker; `huge` records that the true value
    // no longer fits, in which case it can only be the end marker or an invalid offset.
    let mut last_offset: u128 = 1;
    while !bb.src.eof() {
        while bb.next()? != 0 {
            let b = bb.src.read_byte()?;
            dst.write_byte(b)?;
        }
        let mut offset: u128 = 2 + bb.next()? as u128;
        let mut huge = false;
        while bb.next()? == 0 {
            if kind == Kind::B {
                offset = offset.wrapping_mul(2).wrapping_add(bb.next()? as u128);
            } else {
                offset = offset.wrapping_sub(1).wrapping_mul(2).wrapping_add(bb.next()? as u128);
                offset = offset.wrapping_mul(2).wrapping_add(bb.next()? as u128);
            }
            if offset >> 118 != 0 {
                huge = true;
            }
        }
        let mut length: u64;
        if !huge && offset == 2 {
            offset = last_offset;
            length = if kind == Kind::B { 0 } else { bb.next()? };
        } else {
            offset = (offset.wrapping_sub(3) << 8).wrapping_add(bb.src.read_byte()? as u128);
            if offset as u32 == 0xFFFF_FFFF {
                break;
            }
            if huge {
                // The reference reads the length and then fails to replay.
                return Err(Error::Value("the match offset is too large".into()));
            }
            if kind == Kind::B {
                length = 0;
                offset += 1;
            } else {
                length = ((offset ^ 1) & 1) as u64;
                offset = (offset >> 1) + 1;
            }
            last_offset = offset;
        }
        match kind {
            Kind::B | Kind::D => {
                if kind == Kind::B {
                    length = bb.next()?;
                }
                length = 2 * length + bb.next()?;
                if length == 0 {
                    length = 2 + bb.next()?;
                    while bb.next()? == 0 {
                        length = 2 * length + bb.next()?;
                        if length > LENGTH_LIMIT {
                            return Err(too_long());
                        }
                    }
                    length += 2;
                }
                let threshold = if kind == Kind::B { 0xD00 } else { 0x500 };
                length += (offset > threshold) as u64;
            }
            Kind::E => {
                if length != 0 {
                    length = 1 + bb.next()?;
                } else if bb.next()? != 0 {
                    length = 3 + bb.next()?;
                } else {
                    length = 2 + bb.next()?;
                    while bb.next()? == 0 {
                        length = 2 * length + bb.next()?;
                        if length > LENGTH_LIMIT {
                            return Err(too_long());
                        }
                    }
                    length += 3;
                }
                length += (offset > 0x500) as u64;
            }
        }
        dst.replay(offset, length + 1)?;
    }
    Ok(())
}

fn run(kind: Kind, data: &[u8], bits: i64, length_prefix: bool) -> Result<Vec<u8>> {
    let mut src = Reader::new(data);
    let mut dst = if length_prefix { Output::new(src.u32()? as usize) } else { Output::new(0) };
    decompress(kind, src, &mut dst, bits)?;
    Ok(dst.data)
}

fn process(kind: Kind, data: &Chunk, args: &Args, out: &mut Out) -> Result<()> {
    let bits = args.i64("bits")?;
    // Any failure makes the reference try again, assuming that the data has a length prefix.
    let result = match run(kind, &data.data, bits, false) {
        Ok(result) => result,
        Err(Error::NotImplemented(what)) => return Err(Error::NotImplemented(what)),
        Err(_) => run(kind, &data.data, bits, true)?,
    };
    out.emit(result);
    Ok(())
}

/// Decompress data using the NRV2B algorithm.
#[derive(Default)]
pub struct Nrv2b;

impl Unit for Nrv2b {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        process(Kind::B, data, args, out)
    }
}

/// Decompress data using the NRV2D algorithm.
#[derive(Default)]
pub struct Nrv2d;

impl Unit for Nrv2d {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        process(Kind::D, data, args, out)
    }
}

/// Decompress data using the NRV2E algorithm.
#[derive(Default)]
pub struct Nrv2e;

impl Unit for Nrv2e {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        process(Kind::E, data, args, out)
    }
}
