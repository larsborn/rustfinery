//! The unit `bitsnip`.

use num_bigint::BigInt;
use num_traits::{One, Signed, ToPrimitive, Zero};

use crate::args::multibin::SliceVal;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value;

use super::base;

/// Pick a certain range of bits from each block of the input.
#[derive(Default)]
pub struct Bitsnip;

struct Snip {
    shift: BigInt,
    /// The number of bits that are picked.
    width: u64,
    /// The number of bits that the pick takes in the output.
    size: BigInt,
}

/// Collects bits and stores them in bytes, either filling each byte from its lowest bit or
/// from its highest one.
struct BitWriter {
    out: Vec<u8>,
    filled: u32,
    bigendian: bool,
}

impl BitWriter {
    #[inline]
    fn push(&mut self, bit: bool) {
        if self.filled == 0 {
            self.out.push(0);
        }
        if bit {
            let position = if self.bigendian { 7 - self.filled } else { self.filled };
            *self.out.last_mut().unwrap() |= 1 << position;
        }
        self.filled = (self.filled + 1) % 8;
    }

    fn finish(mut self) -> Vec<u8> {
        // leftover bits that do not form a full byte are discarded
        if self.filled != 0 {
            self.out.pop();
        }
        self.out
    }
}

impl Unit for Bitsnip {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let size = base::blocksize(args)?;
        let bigendian = args.flag("bigendian");
        let maxbits = BigInt::from(8 * size);
        let mut snips = Vec::new();
        for slice in args.slices("slices")? {
            let (start, stop, step) = match slice {
                SliceVal::Int(i) => (Some(i.clone()), Some(i + 1), None),
                SliceVal::Slice(a, b, c) => (a, b, c),
            };
            let start = start.unwrap_or_else(BigInt::zero);
            let stop = match stop {
                None => maxbits.clone(),
                Some(stop) if stop > maxbits => {
                    return Err(Error::Value(format!(
                        "the selection {}:{} is out of bounds for the block size {}",
                        start, stop, size
                    )));
                }
                Some(stop) => stop,
            };
            if start >= stop {
                continue;
            }
            let width = &stop - &start;
            let size = match step {
                Some(step) if !step.is_zero() => step,
                _ => width.clone(),
            };
            let width = width.to_u64().ok_or_else(|| Error::Value("the selection is too large".into()))?;
            snips.push(Snip { shift: start, width, size });
        }
        let blocks = data.data.chunks(size);
        let plain = size <= 8
            && snips.iter().all(|s| !s.shift.is_negative() && s.size.to_u64().map_or(false, |n| n >= s.width && n <= 0x10000));
        if plain {
            // every pick is at least as wide in the output as it is in the block
            let mut writer = BitWriter { out: Vec::new(), filled: 0, bigendian };
            let snips: Vec<(u32, u32, u32)> = snips
                .iter()
                .map(|s| (s.shift.to_u32().unwrap(), s.width as u32, s.size.to_u32().unwrap()))
                .collect();
            let mut padded = [0u8; 8];
            for block in blocks {
                let item = if block.len() == size {
                    base::read_small(block, bigendian)
                } else {
                    padded[..size].fill(0);
                    padded[..block.len()].copy_from_slice(block);
                    base::read_small(&padded[..size], bigendian)
                };
                for &(shift, width, total) in &snips {
                    let bits = item >> shift;
                    if bigendian {
                        for _ in width..total {
                            writer.push(false);
                        }
                        for k in (0..width).rev() {
                            writer.push(bits >> k & 1 != 0);
                        }
                    } else {
                        for k in 0..width {
                            writer.push(bits >> k & 1 != 0);
                        }
                        for _ in width..total {
                            writer.push(false);
                        }
                    }
                }
            }
            out.emit(writer.finish());
            return Ok(());
        }
        // The general case follows the reference implementation step by step, since picks that
        // are cut short overlap in the output.
        let negative_shift = || Error::Value("negative shift count".into());
        let shift_of = |n: &BigInt| -> Result<usize> {
            if n.is_negative() {
                return Err(negative_shift());
            }
            n.to_usize().filter(|n| *n <= 0x800_0000).ok_or_else(|| Error::Value("shift count is too large".into()))
        };
        let mut bitsnip_data = BigInt::zero();
        let mut bitsnip_size = BigInt::zero();
        let mut padded = vec![0u8; size];
        for block in blocks {
            let item = if block.len() == size {
                value::int_from_bytes(block, bigendian)
            } else {
                padded.fill(0);
                padded[..block.len()].copy_from_slice(block);
                value::int_from_bytes(&padded, bigendian)
            };
            for snip in &snips {
                let mask = (BigInt::one() << snip.width) - 1;
                let bits = (&item >> shift_of(&snip.shift)?) & mask;
                if bigendian {
                    bitsnip_data <<= shift_of(&snip.size)?;
                    bitsnip_data |= bits;
                } else {
                    bitsnip_data |= bits << shift_of(&bitsnip_size)?;
                }
                bitsnip_size += &snip.size;
            }
        }
        let eight = BigInt::from(8);
        let length = value::floordiv(&value::Value::Int(bitsnip_size.clone()), &value::Value::Int(eight.clone()))?
            .as_int()
            .unwrap();
        let remainder = &bitsnip_size - &length * &eight;
        if !remainder.is_zero() {
            if bigendian {
                bitsnip_data >>= remainder.to_usize().unwrap();
            } else {
                if length.is_negative() {
                    return Err(negative_shift());
                }
                bitsnip_data &= (BigInt::one() << (8 * shift_of(&length)?)) - 1;
            }
        }
        if length.is_negative() {
            return Err(Error::Value("length argument must be non-negative".into()));
        }
        let length = shift_of(&length)?;
        out.emit(value::int_to_bytes(&bitsnip_data, length, bigendian, false)?);
        Ok(())
    }
}
