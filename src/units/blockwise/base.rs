//! What the blockwise units share: block sizes, the arguments of arithmetic units, and the loop
//! that applies an operation to every block.
//!
//! A port of the base classes in `refinery.units.blockwise`. The reference implementation has
//! several code paths for the same operation (numpy, an inlined generator, a failsafe loop); the
//! result of the plain Python path is what is implemented here.

use num_bigint::BigInt;
use num_traits::{One, Signed, ToPrimitive, Zero};

use crate::args::multibin::NumSeq;
use crate::args::{Arg, Args};
use crate::error::{Error, Result};
use crate::value::{self, Value};

/// The block size of a unit: the argument `blocksize`, where zero means one.
pub fn blocksize(args: &Args) -> Result<usize> {
    blocksize_of(args, "blocksize")
}

pub fn blocksize_of(args: &Args, name: &str) -> Result<usize> {
    let size = match args.opt_int(name)? {
        Some(size) => size,
        None => BigInt::one(),
    };
    if size.is_negative() {
        return Err(Error::Value("negative block size".into()));
    }
    if size.is_zero() {
        return Ok(1);
    }
    size.to_usize().filter(|n| *n <= 0x4000_0000).ok_or_else(|| Error::Value("the block size is too large".into()))
}

/// The mask of all bits in the given number of bytes.
pub fn mask(bytes: usize) -> BigInt {
    (BigInt::one() << (8 * bytes)) - 1
}

pub fn read_small(block: &[u8], bigendian: bool) -> u64 {
    let mut v = 0u64;
    if bigendian {
        for b in block {
            v = v << 8 | *b as u64;
        }
    } else {
        for b in block.iter().rev() {
            v = v << 8 | *b as u64;
        }
    }
    v
}

pub fn write_small(mut v: u64, block: &mut [u8], bigendian: bool) {
    if bigendian {
        for b in block.iter_mut().rev() {
            *b = v as u8;
            v >>= 8;
        }
    } else {
        for b in block.iter_mut() {
            *b = v as u8;
            v >>= 8;
        }
    }
}

/// The bytes of a number that is known to be non-negative and to fit the block.
pub fn write_big(v: &BigInt, size: usize, bigendian: bool) -> Result<Vec<u8>> {
    value::int_to_bytes(v, size, bigendian, false)
}

/// An argument of an arithmetic unit before the block size is known.
pub enum Raw {
    Int(BigInt),
    Bytes(Vec<u8>),
    List(Vec<BigInt>),
    Lazy(Box<dyn Iterator<Item = BigInt>>, bool),
}

impl Raw {
    pub fn from_arg(arg: &Arg) -> Result<Raw> {
        Ok(match arg {
            Arg::Seq(NumSeq::Repeat(i)) => Raw::Int(i.clone()),
            Arg::Seq(NumSeq::Bytes(b)) => Raw::Bytes(b.clone()),
            Arg::Seq(NumSeq::List(l)) => Raw::List(l.clone()),
            Arg::Seq(NumSeq::Lazy(make, infinite)) => Raw::Lazy(make(), *infinite),
            Arg::Int(i) => Raw::Int(i.clone()),
            Arg::Bool(b) => Raw::Int(BigInt::from(*b as u8)),
            Arg::Bytes(b) => Raw::Bytes(b.clone()),
            Arg::Str(s) => Raw::Bytes(s.clone().into_bytes()),
            Arg::Val(Value::Int(i)) => Raw::Int(i.clone()),
            Arg::Val(Value::Bool(b)) => Raw::Int(BigInt::from(*b as u8)),
            Arg::Val(Value::Bytes(b)) => Raw::Bytes(b.clone()),
            other => {
                return Err(Error::Type(format!("the argument {:?} is not an integer or a sequence of integers", other)))
            }
        })
    }

    /// Reduces the argument to the given mask and turns it into an endless supply of blocks.
    /// Without a mask, the unit computes with arbitrary precision. Byte strings are not reduced
    /// because each byte fits every block. PYTHON_BUGS.md: shift and rotation counts are reduced
    /// like every other argument, which changes them when they exceed the block mask.
    pub fn operand(self, mask: Option<&BigInt>) -> Operand {
        let reduce = |v: BigInt| match mask {
            Some(m) => v & m,
            None => v,
        };
        match self {
            Raw::Int(i) => Operand::Const(reduce(i)),
            Raw::Bytes(b) => Operand::Bytes(b, 0),
            Raw::List(l) => Operand::Cycle(l.into_iter().map(reduce).collect(), 0),
            Raw::Lazy(source, infinite) => {
                Operand::Lazy { source: Some(source), seen: Vec::new(), position: 0, infinite, mask: mask.cloned() }
            }
        }
    }
}

/// An argument of an arithmetic unit: one value for every block, cyclically.
pub enum Operand {
    Const(BigInt),
    Bytes(Vec<u8>, usize),
    Cycle(Vec<BigInt>, usize),
    Lazy {
        source: Option<Box<dyn Iterator<Item = BigInt>>>,
        /// The items of a finite sequence, kept to repeat them like `itertools.cycle`.
        seen: Vec<BigInt>,
        position: usize,
        infinite: bool,
        mask: Option<BigInt>,
    },
}

fn exhausted() -> Error {
    Error::Value("the argument is an empty sequence".into())
}

impl Operand {
    pub fn next(&mut self) -> Result<BigInt> {
        match self {
            Operand::Const(v) => Ok(v.clone()),
            Operand::Bytes(b, position) => {
                let v = *b.get(*position).ok_or_else(exhausted)?;
                *position = (*position + 1) % b.len();
                Ok(BigInt::from(v))
            }
            Operand::Cycle(items, position) => {
                let v = items.get(*position).ok_or_else(exhausted)?.clone();
                *position = (*position + 1) % items.len();
                Ok(v)
            }
            Operand::Lazy { source, seen, position, infinite, mask } => {
                if let Some(iterator) = source {
                    if let Some(v) = iterator.next() {
                        let v = match mask {
                            Some(m) => v & &*m,
                            None => v,
                        };
                        if !*infinite {
                            seen.push(v.clone());
                        }
                        return Ok(v);
                    }
                    *source = None;
                }
                let v = seen.get(*position).ok_or_else(exhausted)?.clone();
                *position = (*position + 1) % seen.len();
                Ok(v)
            }
        }
    }

    pub fn next_small(&mut self) -> Result<u64> {
        match self {
            Operand::Bytes(b, position) => {
                let v = *b.get(*position).ok_or_else(exhausted)?;
                *position = (*position + 1) % b.len();
                Ok(v as u64)
            }
            other => {
                let v = other.next()?;
                v.to_u64().ok_or_else(|| Error::Overflow("the argument does not fit the block".into()))
            }
        }
    }
}

/// An operation on one block. The left operand is the block; the right one is the argument,
/// which is already reduced to the size of a block. Results are reduced by the caller.
pub trait BlockOp {
    /// The number of arguments that the operation takes.
    const ARITY: usize;
    /// For blocks of at most 8 bytes; `bits` is the number of bits in a block.
    fn small(a: u64, b: u64, bits: u32) -> u64;
    fn big(a: BigInt, b: &BigInt, bits: u64) -> BigInt;
}

/// Applies an operation to every block of the data, as `ArithmeticUnit.process` does for units
/// that do not truncate: an incomplete last block is padded with zero bytes, and the output is
/// cut to the size of the input.
pub fn arithmetic<O: BlockOp>(data: &[u8], size: usize, bigendian: bool, mut operands: Vec<Operand>) -> Result<Vec<u8>> {
    let mut out = data.to_vec();
    if data.is_empty() {
        // without a block, nothing is computed and nothing can fail
        return Ok(out);
    }
    if operands.len() != O::ARITY {
        return Err(Error::Type(format!(
            "the operation takes {} argument(s) but {} were given",
            O::ARITY,
            operands.len()
        )));
    }
    let mut operand = operands.pop();
    if size == 1 {
        // single bytes with a constant or a byte string: the common case
        match &operand {
            None => {
                for b in out.iter_mut() {
                    *b = O::small(*b as u64, 0, 8) as u8;
                }
                return Ok(out);
            }
            Some(Operand::Const(c)) => {
                let c = c.to_u64().unwrap_or(0) & 0xFF;
                for b in out.iter_mut() {
                    *b = O::small(*b as u64, c, 8) as u8;
                }
                return Ok(out);
            }
            Some(Operand::Bytes(key, _)) if !key.is_empty() => {
                for part in out.chunks_mut(key.len()) {
                    for (b, k) in part.iter_mut().zip(key.iter()) {
                        *b = O::small(*b as u64, *k as u64, 8) as u8;
                    }
                }
                return Ok(out);
            }
            _ => {}
        }
    }
    if size <= 8 {
        let bits = 8 * size as u32;
        let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        let constant = match &operand {
            None => Some(0),
            Some(Operand::Const(c)) => Some(c.to_u64().unwrap_or(0) & mask),
            _ => None,
        };
        let mut buffer = [0u8; 8];
        for block in out.chunks_mut(size) {
            let b = match constant {
                Some(c) => c,
                None => operand.as_mut().unwrap().next_small()?,
            };
            if block.len() == size {
                let a = read_small(block, bigendian);
                write_small(O::small(a, b, bits) & mask, block, bigendian);
            } else {
                let padded = &mut buffer[..size];
                padded.fill(0);
                padded[..block.len()].copy_from_slice(block);
                let a = read_small(padded, bigendian);
                write_small(O::small(a, b, bits) & mask, padded, bigendian);
                block.copy_from_slice(&padded[..block.len()]);
            }
        }
        return Ok(out);
    }
    let bits = 8 * size as u64;
    let mask = mask(size);
    let zero = BigInt::zero();
    let mut padded = vec![0u8; size];
    for block in out.chunks_mut(size) {
        let b = match operand.as_mut() {
            Some(operand) => operand.next()?,
            None => zero.clone(),
        };
        let source: &[u8] = if block.len() == size {
            block
        } else {
            padded.fill(0);
            padded[..block.len()].copy_from_slice(block);
            &padded
        };
        let a = value::int_from_bytes(source, bigendian);
        let result = O::big(a, &b, bits) & &mask;
        let bytes = write_big(&result, size, bigendian)?;
        let n = block.len();
        block.copy_from_slice(&bytes[..n]);
    }
    Ok(out)
}
