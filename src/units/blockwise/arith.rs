//! The arithmetic units: `add`, `sub`, `xor`, `shl`, `shr`, `rotl`, `rotr` and `neg`.

use std::marker::PhantomData;

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::base::{self, BlockOp, Operand, Raw};

pub struct AddOp;
pub struct SubOp;
pub struct XorOp;
pub struct ShlOp;
pub struct ShrOp;
pub struct RotlOp;
pub struct RotrOp;
pub struct NegOp;

impl BlockOp for AddOp {
    const ARITY: usize = 1;
    #[inline]
    fn small(a: u64, b: u64, _: u32) -> u64 {
        a.wrapping_add(b)
    }
    fn big(a: BigInt, b: &BigInt, _: u64) -> BigInt {
        a + b
    }
}

impl BlockOp for SubOp {
    const ARITY: usize = 1;
    #[inline]
    fn small(a: u64, b: u64, _: u32) -> u64 {
        a.wrapping_sub(b)
    }
    fn big(a: BigInt, b: &BigInt, _: u64) -> BigInt {
        a - b
    }
}

impl BlockOp for XorOp {
    const ARITY: usize = 1;
    #[inline]
    fn small(a: u64, b: u64, _: u32) -> u64 {
        a ^ b
    }
    fn big(a: BigInt, b: &BigInt, _: u64) -> BigInt {
        a ^ b
    }
}

impl BlockOp for ShlOp {
    const ARITY: usize = 1;
    #[inline]
    fn small(a: u64, b: u64, _: u32) -> u64 {
        if b >= 64 {
            0
        } else {
            a << b
        }
    }
    fn big(a: BigInt, b: &BigInt, bits: u64) -> BigInt {
        // A shift by the block width or more leaves nothing within the block. PYTHON_BUGS.md:
        // the reference implementation runs out of memory for very large shift counts.
        match b.to_u64() {
            Some(n) if n < bits => a << n,
            _ => BigInt::zero(),
        }
    }
}

impl BlockOp for ShrOp {
    const ARITY: usize = 1;
    #[inline]
    fn small(a: u64, b: u64, _: u32) -> u64 {
        if b >= 64 {
            0
        } else {
            a >> b
        }
    }
    fn big(a: BigInt, b: &BigInt, bits: u64) -> BigInt {
        match b.to_u64() {
            Some(n) if n < bits => a >> n,
            _ => BigInt::zero(),
        }
    }
}

impl BlockOp for RotlOp {
    const ARITY: usize = 1;
    #[inline]
    fn small(a: u64, b: u64, bits: u32) -> u64 {
        let shift = (b % bits as u64) as u32;
        if shift == 0 {
            a
        } else {
            (a << shift) | (a >> (bits - shift))
        }
    }
    fn big(a: BigInt, b: &BigInt, bits: u64) -> BigInt {
        let shift = (b % BigInt::from(bits)).to_u64().unwrap_or(0);
        if shift == 0 {
            a
        } else {
            (&a << shift) | (a >> (bits - shift))
        }
    }
}

impl BlockOp for RotrOp {
    const ARITY: usize = 1;
    #[inline]
    fn small(a: u64, b: u64, bits: u32) -> u64 {
        let shift = (b % bits as u64) as u32;
        if shift == 0 {
            a
        } else {
            (a >> shift) | (a << (bits - shift))
        }
    }
    fn big(a: BigInt, b: &BigInt, bits: u64) -> BigInt {
        let shift = (b % BigInt::from(bits)).to_u64().unwrap_or(0);
        if shift == 0 {
            a
        } else {
            (&a >> shift) | (a << (bits - shift))
        }
    }
}

impl BlockOp for NegOp {
    const ARITY: usize = 0;
    #[inline]
    fn small(a: u64, _: u64, _: u32) -> u64 {
        !a
    }
    fn big(a: BigInt, _: &BigInt, _: u64) -> BigInt {
        -a - 1
    }
}

/// The arguments of the unit as blocks, and the block size. With `auto`, the block size of a
/// unit that was not given one is the smallest that holds every numeric argument, as
/// `BinaryOperationWithAutoBlockAdjustment` chooses it.
///
/// The last value tells whether the reference implementation, where numpy is available, works
/// on the input chunk in place: the output then is the input chunk itself, which keeps all of
/// its meta variables. Numpy has no integers of other sizes than 1, 2, 4 and 8 bytes, and it
/// refuses a negative number that was not reduced; this happens to units that choose the block
/// size by the argument.
fn operands(args: &Args, auto: bool) -> Result<(usize, Vec<Operand>, bool)> {
    let given = args.opt_int("blocksize")?.map_or(true, |b| !b.is_zero());
    let mut size = base::blocksize(args)?;
    let mut raw = Vec::new();
    let mut in_place = true;
    for arg in args.list("argument") {
        let mut item = Raw::from_arg(arg)?;
        if auto {
            item = match item {
                Raw::Bytes(b) if b.len() == 1 => Raw::Int(BigInt::from(b[0])),
                Raw::List(l) if l.len() == 1 => Raw::Int(l.into_iter().next().unwrap()),
                other => other,
            };
            if let Raw::Int(i) = &item {
                if !given {
                    in_place &= !i.is_negative();
                    let bits = i.bits() as usize;
                    if bits > size * 8 {
                        size = bits.div_ceil(8);
                    }
                }
            }
        }
        raw.push(item);
    }
    let mask = base::mask(size);
    in_place &= matches!(size, 1 | 2 | 4 | 8);
    Ok((size, raw.into_iter().map(|r| r.operand(Some(&mask))).collect(), in_place))
}

/// A unit that combines each block with an argument.
pub struct Arithmetic<O: BlockOp, const AUTO: bool>(PhantomData<O>);

impl<O: BlockOp, const AUTO: bool> Default for Arithmetic<O, AUTO> {
    fn default() -> Self {
        Arithmetic(PhantomData)
    }
}

impl<O: BlockOp, const AUTO: bool> Unit for Arithmetic<O, AUTO> {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        if O::ARITY > 0 && args.list("argument").is_empty() {
            return Err(Error::Value("a binary operation requires at least one argument".into()));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let (size, operands, in_place) = operands(args, AUTO)?;
        let in_place = in_place && operands.len() == O::ARITY;
        // PYTHON_BUGS.md: with more than one argument, xor ignores all but the first one when
        // the block size is not 1, 2, 4 or 8, and fails otherwise; here it always fails.
        let result = base::arithmetic::<O>(&data.data, size, args.flag("bigendian"), operands)?;
        if in_place {
            data.data = result;
            out.pass(data);
        } else {
            out.emit(result);
        }
        Ok(())
    }
}

pub type Add = Arithmetic<AddOp, true>;
pub type Sub = Arithmetic<SubOp, true>;
pub type Xor = Arithmetic<XorOp, true>;
pub type Shl = Arithmetic<ShlOp, false>;
pub type Shr = Arithmetic<ShrOp, false>;
pub type Rotl = Arithmetic<RotlOp, false>;
pub type Rotr = Arithmetic<RotrOp, false>;
pub type Neg = Arithmetic<NegOp, false>;
