//! Conversion between byte strings and sequences of fixed-size integers.
//!
//! A port of `refinery.lib.chunks`.

use num_bigint::BigInt;

use crate::error::{Error, Result};
use crate::value;

/// Unpacks integers of `blocksize` bytes from the data, one every `step` bytes; a step of zero
/// means the block size. With `pad`, an incomplete final block is padded with zero bytes.
pub fn unpack(data: &[u8], blocksize: usize, bigendian: bool, step: usize, pad: bool) -> Vec<BigInt> {
    let step = if step == 0 { blocksize } else { step };
    if blocksize == 0 {
        return Vec::new();
    }
    let upper = if pad { data.len() } else { (data.len() + 1).saturating_sub(blocksize) };
    let mut out = Vec::with_capacity(upper / step + 1);
    let mut k = 0;
    while k < upper {
        let end = (k + blocksize).min(data.len());
        if end - k == blocksize {
            out.push(value::int_from_bytes(&data[k..end], bigendian));
        } else {
            let mut block = data[k..end].to_vec();
            block.resize(blocksize, 0);
            out.push(value::int_from_bytes(&block, bigendian));
        }
        k += step;
    }
    out
}

/// Packs integers into `blocksize` bytes each. A number that does not fit is an error.
pub fn pack(data: &[BigInt], blocksize: usize, bigendian: bool) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() * blocksize);
    for number in data {
        let bytes = value::int_to_bytes(number, blocksize, bigendian, false).map_err(|_| {
            if blocksize == 1 {
                Error::Value("byte must be in range(0, 256)".into())
            } else {
                Error::Overflow(format!("the integer {} does not fit into {} bytes", number, blocksize))
            }
        })?;
        out.extend(bytes);
    }
    Ok(out)
}
