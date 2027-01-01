//! XXTEA: a block cipher unit whose block size follows the data.

use std::cell::Cell;

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::blocks::{TeaAlgo, TeaKind};
use super::core::{
    block_setup, check_key_size, default_padding, finish_decryption, int_or, pad, prepare, refinery_crypt, KeySizes,
    PADDINGS_LIB,
};

/// XXTEA encryption and decryption. By default, the input is treated as a single block.
pub struct Xxtea {
    /// The block size in bytes. The reference keeps it on the unit, so it is the one of the
    /// chunk that was processed before until the cipher has seen the current one.
    block: Cell<usize>,
}

impl Default for Xxtea {
    fn default() -> Xxtea {
        Xxtea { block: Cell::new(8) }
    }
}

impl Xxtea {
    fn prepare_block(&self, args: &Args, len: usize) -> Result<()> {
        let words = int_or(args, "block_size", 1)?;
        let size = if words <= BigInt::from(1) {
            len.div_ceil(4) * 4
        } else {
            words.to_usize().and_then(|w| w.checked_mul(4)).ok_or_else(|| Error::Value("invalid block size".into()))?
        };
        self.block.set(size);
        Ok(())
    }

    fn crypt(&self, args: &Args, data: &[u8], encrypt: bool) -> Result<Vec<u8>> {
        let bs = self.block.get();
        let prepared = prepare(args, bs, args.generic.reverse)?;
        if prepared.mode == "CTR" && bs != 8 {
            // The counter is built for the actual block size, but the mode for the block size
            // of the cipher class, which is 8.
            return Err(Error::Value("Information in counter object does not align with block size.".into()));
        }
        let algo = TeaAlgo::new(TeaKind::Xxtea, args.bytes("key")?, args.flag("swap"), 0, bs)?;
        refinery_crypt(&algo, &prepared, encrypt, data)
    }
}

impl Unit for Xxtea {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        block_setup(args)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.len() % 8 == 0 {
            Some(true)
        } else {
            None
        }
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let padding = default_padding(args)?;
        check_key_size("xxtea", args.bytes("key")?.len(), &KeySizes::List(&[16]))?;
        self.prepare_block(args, data.data.len())?;
        let result = match self.crypt(args, &data.data, false) {
            Err(Error::Value(message)) => {
                let bs = self.block.get();
                if bs == 0 {
                    return Err(Error::ZeroDivision("integer modulo by zero".into()));
                }
                let overlap = data.data.len() % bs;
                if overlap == 0 {
                    return Err(Error::Value(message));
                }
                let keep = data.data.len() - overlap;
                self.crypt(args, &data.data[..keep], false)?
            }
            other => other?,
        };
        out.emit(finish_decryption(result, self.block.get(), padding)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut input = data.data.clone();
        if let Some(padding) = default_padding(args)? {
            if PADDINGS_LIB.contains(&padding.as_str()) {
                // PYTHON_BUGS.md: the padding uses the block size of the previous chunk, or 8
                // for the first one.
                pad(&mut input, self.block.get(), &padding)?;
            }
        }
        self.prepare_block(args, input.len())?;
        out.emit(self.crypt(args, &input, true)?);
        Ok(())
    }
}
