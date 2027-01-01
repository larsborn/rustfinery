//! The unit `alu`.

use num_bigint::BigInt;
use num_traits::{One, Signed, ToPrimitive, Zero};

use crate::args::multibin::SliceVal;
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::pyexpr;
use crate::unit::{Out, Unit};
use crate::value::{self, Value};

use super::base::{self, Operand, Raw};
use super::expr::{Expression, Scope};

/// General arithmetic-logic, blockwise operations on the input data.
#[derive(Default)]
pub struct Alu;

/// The variables of the expressions: the meta variables of the chunk, the state of the unit,
/// and the functions that the unit defines.
struct Context<'a> {
    chunk: &'a Chunk,
    /// The number of bits of the precision; `None` for arbitrary precision.
    fbits: Option<u64>,
    /// The mask of the precision; -1 for arbitrary precision.
    fmask: Value,
    n: Value,
    s: Option<Value>,
    k: Option<Value>,
    b: Option<Value>,
    e: Option<Value>,
    v: Option<Value>,
    a: Option<Value>,
}

fn arity(name: &str, args: &[Value], count: usize) -> Result<()> {
    if args.len() != count {
        return Err(Error::Type(format!("{}() takes {} positional argument(s) but {} were given", name, count, args.len())));
    }
    Ok(())
}

impl Context<'_> {
    fn unsigned(&self, n: &Value) -> Result<Value> {
        let n = pyexpr::call_builtin("int", std::slice::from_ref(n), &[])?;
        value::bitand(&n, &self.fmask)
    }

    fn signed(&self, n: &Value) -> Result<Value> {
        let n = self.unsigned(n)?;
        let (Some(bits), Some(v)) = (self.fbits, n.as_int()) else { return Ok(n) };
        if (&v >> (bits - 1) as usize).is_zero() {
            Ok(n)
        } else {
            Ok(Value::Int(v - (BigInt::one() << bits as usize)))
        }
    }

    /// `(n >> k) | (n << (fbits - k)) & fmask` or the same with the shifts exchanged; plain
    /// shifts in arbitrary precision.
    fn rotate(&self, n: &Value, k: &Value, right: bool) -> Result<Value> {
        let (first, second): (fn(&Value, &Value) -> Result<Value>, fn(&Value, &Value) -> Result<Value>) =
            if right { (value::rshift, value::lshift) } else { (value::lshift, value::rshift) };
        let Some(bits) = self.fbits else { return first(n, k) };
        let upper = first(n, k)?;
        let rest = value::sub(&Value::int(bits), k)?;
        let lower = value::bitand(&second(n, &rest)?, &self.fmask)?;
        value::bitor(&upper, &lower)
    }

    fn meta(&self, name: &str) -> Option<Value> {
        if name == "index" || self.chunk.meta.stored(name).is_some() {
            self.chunk.meta.get(name, &self.chunk.data)
        } else {
            None
        }
    }
}

impl Scope for Context<'_> {
    fn variable(&self, name: &str) -> Option<Value> {
        let own = match name {
            "N" => Some(&self.n),
            "S" => self.s.as_ref(),
            "K" => self.k.as_ref(),
            "B" => self.b.as_ref(),
            "E" => self.e.as_ref(),
            "V" => self.v.as_ref(),
            "A" => self.a.as_ref(),
            // the functions of the unit hide meta variables with these names
            "I" | "U" | "R" | "L" | "X" | "M" => return None,
            _ => None,
        };
        own.cloned().or_else(|| self.meta(name))
    }

    fn call(&self, name: &str, args: &[Value]) -> Option<Result<Value>> {
        let call = || -> Result<Value> {
            match name {
                "I" => {
                    arity(name, args, 1)?;
                    self.signed(&args[0])
                }
                "U" => {
                    arity(name, args, 1)?;
                    self.unsigned(&args[0])
                }
                "R" | "L" => {
                    arity(name, args, 2)?;
                    self.rotate(&args[0], &args[1], name == "R")
                }
                "X" => {
                    arity(name, args, 1)?;
                    value::bitxor(&args[0], &self.fmask)
                }
                _ => {
                    arity(name, args, 2)?;
                    let bits = value::sub(&value::lshift(&Value::int(1), &args[1])?, &Value::int(1))?;
                    value::bitand(&args[0], &bits)
                }
            }
        };
        match name {
            "I" | "U" | "R" | "L" | "X" | "M" => Some(call()),
            _ => None,
        }
    }
}

impl Unit for Alu {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        let mut epilogue = args.opt_str("epilogue")?.unwrap_or("").to_string();
        for (flag, expression) in [("cbc", "(B)"), ("inc", "S+1"), ("dec", "S-1"), ("ctr", "S+B"), ("lcg", "S")] {
            let set = match args.get(flag) {
                Arg::None => false,
                Arg::Bool(b) => *b,
                _ => true,
            };
            if !set {
                continue;
            }
            if !epilogue.is_empty() {
                return Err(Error::Value(format!(
                    "Ambiguous specification; epilogue was already set to {} when --{} was parsed.",
                    epilogue, flag
                )));
            }
            epilogue = expression.to_string();
        }
        if args.opt_str("operator")?.unwrap_or("").is_empty() {
            return Err(Error::Value("No definition given".into()));
        }
        if epilogue.is_empty() {
            epilogue.push('S');
        }
        args.set("epilogue", Arg::Str(epilogue));
        if args.opt_str("prologue")?.unwrap_or("").is_empty() {
            args.set("prologue", Arg::Str("S".into()));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let size = base::blocksize(args)?;
        let bigendian = args.flag("bigendian");
        let precision = match args.opt_int("precision")? {
            Some(p) if p.is_zero() => None,
            Some(p) if p.is_positive() => {
                Some(p.to_usize().filter(|p| *p <= 0x100_0000).ok_or_else(|| Error::Value("the precision is too large".into()))?)
            }
            _ => Some(size),
        };
        let fmask = match precision {
            Some(p) => base::mask(p),
            None => -BigInt::one(),
        };
        let reduction = if fmask.is_positive() { Some(&fmask) } else { None };

        let mut epilogue = args.str("epilogue")?.to_string();
        match args.opt_slice("lcg")? {
            None => {}
            Some(SliceVal::Slice(Some(a), Some(b), m)) => {
                if !a.is_one() {
                    epilogue = format!("{}*{}", epilogue, a);
                }
                if !b.is_zero() {
                    epilogue = format!("{}+{}", epilogue, b);
                }
                if let Some(m) = m.as_ref().filter(|m| !m.is_zero()) {
                    epilogue = format!("({})%{}", epilogue, m);
                }
            }
            Some(_) => {
                return Err(Error::Value(
                    "Invalid LCG specification. Both a multiplier and an increment must be specified.".into(),
                ))
            }
        }
        let prologue = Expression::parse(args.str("prologue")?, reduction)?;
        let epilogue = Expression::parse(&epilogue, reduction)?;
        let operator = Expression::parse(args.str("operator")?, reduction)?;

        let mut context = Context {
            chunk: &*data,
            fbits: precision.map(|p| 8 * p as u64),
            fmask: Value::Int(fmask.clone()),
            n: Value::int(data.data.len()),
            s: None,
            k: None,
            b: None,
            e: None,
            v: None,
            a: None,
        };
        let seed = match args.get("seed") {
            Arg::Str(seed) => Expression::parse(seed, reduction)?.eval(&context)?,
            Arg::Int(seed) => Value::Int(seed.clone()),
            Arg::None => Value::int(0),
            other => return Err(Error::Type(format!("invalid seed: {:?}", other))),
        };
        context.s = Some(seed);
        for _ in 0..args.opt_i64("skip")?.unwrap_or(0) {
            context.s = Some(prologue.eval(&context)?);
            context.s = Some(epilogue.eval(&context)?);
        }

        let mut operands: Vec<Operand> = args
            .list("argument")
            .iter()
            .map(|arg| Raw::from_arg(arg).map(|raw| raw.operand(reduction)))
            .collect::<Result<_>>()?;
        let blockmask = base::mask(size);
        let wide = precision.map_or(true, |p| p > size);
        let mut result = Vec::with_capacity(data.data.len() + size);
        let mut padded = vec![0u8; size];
        // PYTHON_BUGS.md: when an expression fails for a block, the reference implementation
        // starts over with the state it had reached and returns garbage; this is an error here.
        for (index, block) in data.data.chunks(size).enumerate() {
            let source: &[u8] = if block.len() == size {
                block
            } else {
                padded.fill(0);
                padded[..block.len()].copy_from_slice(block);
                &padded
            };
            let item = Value::Int(value::int_from_bytes(source, bigendian));
            let index = BigInt::from(index);
            let index = if reduction.is_some() { index & &fmask } else { index };
            let values: Vec<Value> = operands.iter_mut().map(|o| o.next().map(Value::Int)).collect::<Result<_>>()?;
            context.k = Some(Value::Int(index));
            context.b = Some(item.clone());
            context.e = Some(item);
            if let Some(first) = values.first() {
                context.a = Some(first.clone());
            }
            context.v = Some(Value::Tuple(values));
            context.s = Some(prologue.eval(&context)?);
            context.b = Some(operator.eval(&context)?);
            context.s = Some(epilogue.eval(&context)?);
            let value = value::bitand(context.b.as_ref().unwrap(), &context.fmask)?;
            let mut value = value.as_int().ok_or_else(|| Error::Type("the result of the operation is not an integer".into()))?;
            if wide {
                value &= &blockmask;
            }
            result.extend(base::write_big(&value, size, bigendian)?);
        }
        result.truncate(data.data.len());
        out.emit(result);
        Ok(())
    }
}
