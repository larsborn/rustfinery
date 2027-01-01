//! Parts of `refinery.units.formats.exe.EmulatingUnit` that the emulating units share, and
//! `refinery.lib.types.bounds`.

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use crate::args::multibin::{sliceobj, SliceVal};
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::{Arch, Executable};

use super::abstraction::Engine;

/// `slice(start, stop)` of an emulation range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub start: Option<BigInt>,
    pub stop: Option<BigInt>,
}

/// `EmulatingUnit.__init__`: the engine from `-e` and the switches `--se`, `--ic`, `--uc`.
pub fn engine(args: &Args) -> Result<Engine> {
    let se = args.flag("se");
    let ic = args.flag("ic");
    let uc = args.flag("uc");
    if [se, ic, uc].iter().filter(|x| **x).count() > 1 {
        return Err(Error::Value("Too many emulators selected.".into()));
    }
    if se {
        return Ok(Engine::Speakeasy);
    }
    if ic {
        return Ok(Engine::Icicle);
    }
    if uc {
        return Ok(Engine::Unicorn);
    }
    let name = args.str("engine")?;
    Engine::from_name(name).ok_or_else(|| Error::Value(format!("invalid engine: {}", name)))
}

/// The engines other than unicorn are not ported.
pub fn require_unicorn(engine: Engine) -> Result<()> {
    if engine != Engine::Unicorn {
        return Err(Error::NotImplemented(format!("the emulator engine {} is not implemented", engine.name())));
    }
    Ok(())
}

/// The architecture for blobs (`-a`).
pub fn arch(args: &Args) -> Result<Arch> {
    let name = args.str("arch")?.to_lowercase();
    Ok(match name.as_str() {
        "x32" => Arch::X32,
        "x64" => Arch::X64,
        "arm32" => Arch::Arm32,
        "arm64" => Arch::Arm64,
        "mips16" => Arch::Mips16,
        "mips32" => Arch::Mips32,
        "mips64" => Arch::Mips64,
        "ppc32" => Arch::Ppc32,
        "ppc64" => Arch::Ppc64,
        "sparc32" => Arch::Sparc32,
        "sparc64" => Arch::Sparc64,
        _ => return Err(Error::Value(format!("invalid architecture: {}", name))),
    })
}

pub fn base(args: &Args) -> Result<Option<i128>> {
    match args.opt_int("base")? {
        None => Ok(None),
        Some(b) => b.to_i128().map(Some).ok_or_else(|| Error::Overflow("the base address is too large".into())),
    }
}

/// `str.casefold` for the characters that matter here: lower case, with the special foldings
/// of the sharp s and the long s.
pub fn casefold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            'ß' => out.push_str("ss"),
            'ſ' => out.push('s'),
            _ => out.extend(c.to_lowercase()),
        }
    }
    out
}

/// `re.fullmatch('(?i)(?:sub_|fun_|0x)?([A-F0-9]+)H?', a)`
fn hex_name(a: &str) -> Option<BigInt> {
    let lower = a.to_ascii_lowercase();
    let mut rest = lower.as_str();
    for prefix in ["sub_", "fun_", "0x"] {
        if let Some(r) = rest.strip_prefix(prefix) {
            // the regular expression backtracks when the digits are missing
            if !r.is_empty() && hex_digits_then_h(r).is_some() {
                rest = r;
                break;
            }
        }
    }
    let digits = hex_digits_then_h(rest)?;
    BigInt::parse_bytes(digits.as_bytes(), 16)
}

fn hex_digits_then_h(s: &str) -> Option<&str> {
    if !s.is_ascii() {
        return None;
    }
    let all = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_hexdigit());
    if all(s) {
        return Some(s);
    }
    let t = s.strip_suffix('h')?;
    if all(t) {
        Some(t)
    } else {
        None
    }
}

/// `EmulatingUnit._parse_address`
pub fn parse_address(chunk: &Chunk, exe: &Executable, a: &str) -> Result<Cursor> {
    match sliceobj(a, Some(chunk), true, true) {
        Ok(SliceVal::Int(i)) => Ok(Cursor { start: Some(i), stop: None }),
        Ok(SliceVal::Slice(start, stop, step)) => {
            if let Some(step) = &step {
                if !step.is_zero() && *step != BigInt::from(1) {
                    if stop.is_some() {
                        return Err(Error::Value(format!("invalid emulation range: {}", a)));
                    }
                    let Some(s) = start.clone() else {
                        return Err(Error::Type(
                            "unsupported operand type(s) for +: 'NoneType' and 'int'".into(),
                        ));
                    };
                    return Ok(Cursor { start: Some(s.clone()), stop: Some(s + step) });
                }
            }
            Ok(Cursor { start, stop })
        }
        Err(_) => {
            if let Some(v) = hex_name(a) {
                return Ok(Cursor { start: Some(v), stop: None });
            }
            let (all, error) = exe.symbols();
            if let Some(error) = error {
                return Err(error.into());
            }
            let folded = casefold(a);
            let filters: [&dyn Fn(&crate::executable::Symbol) -> bool; 4] = [
                &|s| casefold(&s.get_name()) == folded,
                &|s| s.get_name() == a,
                &|s| s.function,
                &|s| s.exported,
            ];
            let mut symbols = all;
            for f in filters.iter() {
                symbols.retain(|s| f(s));
                if symbols.len() == 1 {
                    return Ok(Cursor { start: Some(BigInt::from(symbols[0].address)), stop: None });
                }
            }
            if symbols.len() > 1 {
                Err(Error::Value(format!(
                    "there are {} exported function symbol named \"{}\", please specify the address",
                    symbols.len(),
                    a
                )))
            } else {
                Err(Error::Key(format!("no symbol with name \"{}\" was found", a)))
            }
        }
    }
}

/// `refinery.lib.types.bounds[slice]`
#[derive(Clone, Debug)]
pub struct Bounds {
    min: BigInt,
    max: Option<BigInt>,
    inc: BigInt,
}

impl Bounds {
    pub fn new(slice: &SliceVal) -> Result<Bounds> {
        match slice {
            SliceVal::Int(i) => Ok(Bounds { min: i.clone(), max: Some(i.clone()), inc: BigInt::from(1) }),
            SliceVal::Slice(a, b, c) => {
                let truthy = |v: &Option<BigInt>| v.as_ref().filter(|x| !x.is_zero()).cloned();
                let min = truthy(a).unwrap_or_else(BigInt::zero);
                let max = truthy(b);
                let inc = truthy(c).unwrap_or_else(|| BigInt::from(1));
                if let Some(m) = &max {
                    if *m < min {
                        return Err(Error::Value(format!("The maximum {} is lesser than the minimum {}.", m, min)));
                    }
                }
                if inc.is_negative() {
                    return Err(Error::Value("Negative step size not supported for range expressions.".into()));
                }
                Ok(Bounds { min, max, inc })
            }
        }
    }

    pub fn contains(&self, value: i128) -> bool {
        let v = BigInt::from(value);
        if v < self.min {
            return false;
        }
        if let Some(m) = &self.max {
            if v > *m {
                return false;
            }
        }
        ((v - &self.min) % &self.inc).is_zero()
    }
}
