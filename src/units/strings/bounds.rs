//! Inclusive integer ranges given as slices: a port of `refinery.lib.types.BoundsType`.

use num_bigint::BigInt;
use num_traits::{Signed, Zero};

use crate::args::multibin::SliceVal;
use crate::error::{Error, Result};

pub struct Bounds {
    pub min: BigInt,
    /// The inclusive upper bound; `None` for an unbounded range.
    pub max: Option<BigInt>,
    pub inc: BigInt,
}

impl Bounds {
    pub fn new(bounds: &SliceVal) -> Result<Bounds> {
        match bounds {
            SliceVal::Int(i) => Ok(Bounds { min: i.clone(), max: Some(i.clone()), inc: BigInt::from(1) }),
            SliceVal::Slice(start, stop, step) => {
                let truthy = |v: &Option<BigInt>| v.clone().filter(|v| !v.is_zero());
                let min = truthy(start).unwrap_or_default();
                let max = truthy(stop);
                let inc = truthy(step).unwrap_or_else(|| BigInt::from(1));
                if let Some(max) = &max {
                    if max < &min {
                        return Err(Error::Value(format!("The maximum {} is lesser than the minimum {}.", max, min)));
                    }
                }
                if inc.is_negative() {
                    return Err(Error::Value("Negative step size not supported for range expressions.".into()));
                }
                Ok(Bounds { min, max, inc })
            }
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = BigInt> + '_ {
        let mut next = self.min.clone();
        std::iter::from_fn(move || {
            if let Some(max) = &self.max {
                if &next > max {
                    return None;
                }
            }
            let value = next.clone();
            next += &self.inc;
            Some(value)
        })
    }
}
