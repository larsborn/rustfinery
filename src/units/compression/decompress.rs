//! The unit `decompress`: tries all decompression units and returns the most plausible result.

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Instance, Out, Unit};
use crate::value::Value;

use super::structured::has_structure;

const NOT_MANGLED: u8 = 0b000001;
const VALID_DATA: u8 = 0b000010;
const KNOWN_FORMAT: u8 = 0b000100;
const HAD_OUTPUT: u8 = 0b001000;
const SUCCESSFUL: u8 = 0b011000;
const KNOWN_FORMAT_OUT: u8 = 0b100000;

/// The outcome of one attempt to decompress the input.
struct Attempt {
    method: usize,
    rating: u8,
    size: usize,
    result: Option<Vec<u8>>,
    cutoff: usize,
    prefix: Option<u8>,
}

impl Attempt {
    fn len(&self) -> usize {
        self.result.as_ref().map_or(0, Vec::len)
    }

    fn ratio(&self) -> f64 {
        (self.size + self.prefix.is_some() as usize - self.cutoff) as f64 / self.len() as f64
    }

    fn unmodified(&self) -> bool {
        self.prefix.is_none() && self.cutoff == 0
    }
}

/// What one engine made of one input.
enum Verdict {
    Output(Vec<u8>),
    Partial(Vec<u8>),
    Failure,
}

enum Engine {
    Unit(Instance),
    /// The variant of `lzma` that searches less; see `_auto_decompress_lzma`.
    Lzma,
}

impl Engine {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        match self {
            Engine::Unit(instance) => instance.handles(data),
            Engine::Lzma => Unit::handles(&super::lzma::Lzma::default(), data),
        }
    }

    fn run(&mut self, data: &[u8]) -> Verdict {
        let outcome = catch_unwind(AssertUnwindSafe(|| match self {
            Engine::Unit(instance) => {
                let mut chunk = Chunk::new(data.to_vec());
                let acted = instance.act_on(&mut chunk);
                match (acted.outputs.into_iter().next(), acted.error) {
                    (Some(first), _) => Verdict::Output(first.data),
                    (None, Some(Error::Partial { partial, .. })) => Verdict::Partial(partial),
                    (None, _) => Verdict::Failure,
                }
            }
            Engine::Lzma => match super::lzma::decompress_with(data, &super::lzma::SEARCH_AUTO) {
                Ok(result) => Verdict::Output(result),
                Err(Error::Partial { partial, .. }) => Verdict::Partial(partial),
                Err(_) => Verdict::Failure,
            },
        }));
        // A panic is a defect of the engine; here it counts like any other failure of it.
        outcome.unwrap_or(Verdict::Failure)
    }
}

/// A port of `refinery.lib.types.BoundsType`.
struct Bounds {
    min: BigInt,
    max: Option<BigInt>,
    inc: BigInt,
}

impl Bounds {
    fn new(start: &Option<BigInt>, stop: &Option<BigInt>, step: &Option<BigInt>) -> Result<Bounds> {
        let nonzero = |v: &Option<BigInt>| v.clone().filter(|v| !v.is_zero());
        let min = nonzero(start).unwrap_or_else(BigInt::zero);
        let max = nonzero(stop);
        let inc = nonzero(step).unwrap_or_else(|| BigInt::from(1));
        if let Some(max) = &max {
            if max < &min {
                return Err(Error::Value(format!("The maximum {} is lesser than the minimum {}.", max, min)));
            }
        }
        if inc.is_negative() {
            return Err(Error::value("Negative step size not supported for range expressions."));
        }
        Ok(Bounds { min, max, inc })
    }

    fn contains(&self, value: usize) -> bool {
        let value = BigInt::from(value);
        if value < self.min {
            return false;
        }
        if let Some(max) = &self.max {
            if &value > max {
                return false;
            }
        }
        ((value - &self.min) % &self.inc).is_zero()
    }
}

/// Attempts all available decompression units against the input and returns the output of the
/// most successful one.
#[derive(Default)]
pub struct Decompress {
    engines: Vec<(String, Engine, bool)>,
}

impl Decompress {
    fn build(&mut self) -> Result<()> {
        if !self.engines.is_empty() {
            return Ok(());
        }
        let mut add = |label: &str, name: &str, argv: &[&str]| -> Result<()> {
            let engine = if name == "lzma" { Engine::Lzma } else { Engine::Unit(Instance::assemble(name, argv)?) };
            let careful = matches!(name, "lznt1" | "flz" | "lzjb");
            self.engines.push((label.to_string(), engine, careful));
            Ok(())
        };
        add("mscf[xpress]", "mscf", &["xpress"])?;
        add("mscf[xpress-huff]", "mscf", &["xpress-huff"])?;
        add("lzx[-w]", "lzx", &["-w"])?;
        add("lzx", "lzx", &[])?;
        for name in [
            "mscf", "pkw", "zstd", "szdd", "bz2", "zl", "lzf", "flz", "lzma", "lzw", "jcalg", "lzo", "aplib", "qlz",
            "brotli", "blz", "lzjb", "lz4", "lznt1", "nrv2e", "nrv2d", "nrv2b",
        ] {
            add(name, name, &[])?;
        }
        Ok(())
    }
}

impl Unit for Decompress {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        if let Some(ratio) = args.opt_float("min_ratio")? {
            if ratio <= 0.0 {
                return Err(Error::value("The compression factor must be nonnegative."));
            }
        }
        self.build()
    }

    fn process(&mut self, chunk: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        self.build()?;
        let data: &[u8] = &chunk.data;
        let tiny = match args.opt_slice("expand_limits")? {
            Some(crate::args::multibin::SliceVal::Slice(a, b, c)) => Bounds::new(a, b, c)?,
            Some(crate::args::multibin::SliceVal::Int(i)) => {
                Bounds { min: i.clone(), max: Some(i.clone()).filter(|i| !i.is_zero()), inc: BigInt::from(1) }
            }
            None => Bounds { min: BigInt::zero(), max: None, inc: BigInt::from(1) },
        };
        let prepend = args.flag("prepend");
        let strict = args.flag("strict_limits");
        let tolerance = args.int("tolerance")?.to_i64().unwrap_or(i64::MAX);
        let expand_factor = args.opt_float("expand_factor")?.unwrap_or(1.75);
        let mut max_ratio = args.opt_float("max_ratio")?.unwrap_or(1.0);
        let mut min_ratio = args.opt_float("min_ratio")?.unwrap_or(0.0001);
        if !strict && tiny.contains(data.len()) {
            max_ratio *= expand_factor;
            min_ratio /= expand_factor;
        }

        let mut buffer = Vec::new();
        if prepend {
            buffer.reserve(1 + data.len());
            buffer.push(0);
            buffer.extend_from_slice(data);
        }

        let mut best_by_rating: BTreeMap<u8, Attempt> = BTreeMap::new();

        for index in 0..self.engines.len() {
            let careful = self.engines[index].2;
            let no_prefix = self.engines[index].0 == "pkw";

            let mut attempt = |engine: &mut Engine, cutoff: usize, prefix: Option<u8>| -> Result<Attempt> {
                let mut rating = VALID_DATA;
                if cutoff == 0 && prefix.is_none() && !careful {
                    rating |= NOT_MANGLED;
                }
                // Cutting off more than there is leaves nothing, as slicing does.
                let mut ingest: &[u8] = &data[cutoff.min(data.len())..];
                if let Some(prefix) = prefix {
                    if !buffer.is_empty() {
                        buffer[0] = prefix;
                        ingest = &buffer;
                    }
                }
                let failed = |rating: u8, result: Option<Vec<u8>>| Attempt {
                    method: index,
                    rating,
                    size: data.len(),
                    result,
                    cutoff,
                    prefix,
                };
                match engine.handles(ingest) {
                    Some(true) => rating |= KNOWN_FORMAT,
                    Some(false) => return Ok(failed(0, None)),
                    None => {}
                }
                Ok(match engine.run(ingest) {
                    Verdict::Partial(partial) => failed(rating | HAD_OUTPUT, Some(partial)),
                    Verdict::Failure => failed(rating, None),
                    Verdict::Output(result) => {
                        rating |= SUCCESSFUL;
                        // An error of the format detection ends the unit, as in the reference:
                        // see PYTHON_BUGS.md.
                        if has_structure(&result)? {
                            rating |= KNOWN_FORMAT_OUT;
                        }
                        failed(rating, Some(result))
                    }
                })
            };

            let update = |best_by_rating: &mut BTreeMap<u8, Attempt>, new: Attempt, discard_if_too_good: bool| {
                if new.len() == 0 {
                    return;
                }
                let ratio = new.ratio();
                let known = new.rating & KNOWN_FORMAT != 0;
                if (strict || !known) && !(min_ratio <= ratio && ratio <= max_ratio) {
                    return;
                }
                let best = best_by_rating.get(&new.rating);
                let threshold = match best {
                    Some(best) if new.unmodified() && !best.unmodified() => 1.00,
                    _ => 0.95,
                };
                let mut q = 0.0;
                if let Some(best) = best {
                    q = best.len() as f64 / new.len() as f64;
                    if q > 1.0 {
                        // The reference forces a reset here.
                        q = -1.0;
                        let vb = best.result.as_deref().unwrap_or_default();
                        let vn = new.result.as_deref().unwrap_or_default();
                        if new.cutoff != 0 && vb.ends_with(vn) {
                            return;
                        }
                    }
                }
                if q < threshold {
                    if best.is_some() && discard_if_too_good {
                        if q < 0.5 {
                            return;
                        }
                        if new.rating & SUCCESSFUL != SUCCESSFUL {
                            return;
                        }
                    }
                    best_by_rating.insert(new.rating, new);
                }
            };

            let current = |best_by_rating: &BTreeMap<u8, Attempt>| best_by_rating.keys().next_back().copied().unwrap_or(0);

            let mut t = 0i64;
            while t <= tolerance {
                if current(&best_by_rating) >= SUCCESSFUL && careful && t > 0 {
                    break;
                }
                let new = attempt(&mut self.engines[index].1, t as usize, None)?;
                update(&mut best_by_rating, new, careful);
                t += 1;
            }
            if prepend && !no_prefix && current(&best_by_rating) < SUCCESSFUL {
                for p in 0..=255u8 {
                    let new = attempt(&mut self.engines[index].1, 0, Some(p))?;
                    update(&mut best_by_rating, new, careful);
                }
            }
        }

        for (_, dc) in best_by_rating.into_iter().rev() {
            if dc.rating & HAD_OUTPUT == 0 {
                continue;
            }
            let method = self.engines[dc.method].0.clone();
            out.emit_labelled(dc.result.unwrap_or_default(), [("method", Value::Str(method))]);
            return Ok(());
        }
        Err(Error::value("no compression engine worked"))
    }
}
