//! The unit `ngrams`.

use std::collections::HashSet;

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::{self, Value};

use super::bounds::Bounds;

/// Extract all n-grams from the input.
#[derive(Default)]
pub struct Ngrams;

impl Unit for Ngrams {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let size = args.opt_slice("size")?.ok_or_else(|| Error::Type("the size is missing".into()))?;
        let bounds = Bounds::new(size)?;
        let length = data.data.len() as i64;
        for n in bounds.iter() {
            let Some(n) = n.to_i64().filter(|n| *n <= length) else { break };
            let mut seen: HashSet<&[u8]> = HashSet::new();
            for index in 0..(length - n + 1) {
                // A negative size makes for odd slices; they are taken like Python takes them.
                let (a, b, _) = value::slice_indices(
                    Some(&BigInt::from(index)),
                    Some(&BigInt::from(index + n)),
                    None,
                    data.data.len(),
                )?;
                let block: &[u8] = if a < b { &data.data[a as usize..b as usize] } else { &[] };
                if !seen.insert(block) {
                    continue;
                }
                out.emit_labelled(block.to_vec(), [("start", Value::int(index)), ("end", Value::int(index + n))]);
            }
        }
        Ok(())
    }
}
