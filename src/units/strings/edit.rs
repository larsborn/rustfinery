//! The unit `edit`.

use num_bigint::BigInt;

use crate::args::multibin::SliceVal;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value;

/// Overwrites the input chunk at a given slice with a given piece of data.
#[derive(Default)]
pub struct Edit;

impl Unit for Edit {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let string = args.bytes("string")?;
        let offset = args.opt_slice("offset")?.ok_or_else(|| Error::Type("the offset is missing".into()))?;
        let (a, b, c) = match offset {
            SliceVal::Int(i) => (Some(i.clone()), Some(i + BigInt::from(string.len())), None),
            SliceVal::Slice(a, b, c) => (a.clone(), b.clone(), c.clone()),
        };
        let (start, stop, step) = value::slice_indices(a.as_ref(), b.as_ref(), c.as_ref(), data.data.len())?;
        if step == 1 {
            let start = start as usize;
            let stop = (stop as usize).max(start);
            data.data.splice(start..stop, string.iter().copied());
        } else {
            let positions = value::slice_positions(start, stop, step);
            if string.is_empty() {
                // Assigning nothing to an extended slice deletes the items that it selects.
                let mut drop = vec![false; data.data.len()];
                for k in positions {
                    drop[k] = true;
                }
                let mut k = 0;
                data.data.retain(|_| {
                    k += 1;
                    !drop[k - 1]
                });
            } else {
                if positions.len() != string.len() {
                    return Err(Error::Value(format!(
                        "attempt to assign bytes of size {} to extended slice of size {}",
                        string.len(),
                        positions.len()
                    )));
                }
                for (k, b) in positions.into_iter().zip(string) {
                    data.data[k] = *b;
                }
            }
        }
        out.pass(data);
        Ok(())
    }
}
