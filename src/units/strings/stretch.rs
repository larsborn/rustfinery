//! The unit `stretch`.

use num_traits::{Signed, ToPrimitive};

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// Stretch the input data by repeating every byte a number of times.
#[derive(Default)]
pub struct Stretch;

/// The stretching factors. Only a factor that was computed from the data can be less than one
/// here, because the others are checked when the unit is built.
fn counts(args: &Args, reverse: bool) -> Result<Vec<usize>> {
    let counts: Vec<usize> = args
        .list("count")
        .iter()
        .map(|item| match item {
            Arg::Int(i) if i.is_negative() && reverse => {
                Err(Error::Value("Stop argument for islice() must be None or an integer: 0 <= x <= sys.maxsize.".into()))
            }
            Arg::Int(i) if i.is_negative() => Ok(0),
            Arg::Int(i) => i.to_usize().ok_or_else(|| Error::Value("the stretching factor is too large".into())),
            other => Err(Error::Type(format!("the stretching factor is not an integer: {:?}", other))),
        })
        .collect::<Result<_>>()?;
    Ok(if counts.is_empty() { vec![2] } else { counts })
}

impl Unit for Stretch {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        let invalid = args.list("count").iter().any(|item| matches!(item, Arg::Int(i) if !i.is_positive()));
        if invalid {
            return Err(Error::Value("You can not use a stretching factor of less than 1.".into()));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let counts = counts(args, false)?;
        let mut result = Vec::with_capacity(data.data.len() * 2);
        for (byte, count) in data.data.iter().zip(counts.iter().cycle()) {
            result.extend(std::iter::repeat(*byte).take(*count));
        }
        out.emit(result);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let counts = counts(args, true)?;
        let mut result = Vec::new();
        let mut position = 0;
        for count in counts.iter().cycle() {
            if position >= data.data.len() || *count == 0 {
                break;
            }
            result.push(data.data[position]);
            position = position.saturating_add(*count);
        }
        out.emit(result);
        Ok(())
    }
}
