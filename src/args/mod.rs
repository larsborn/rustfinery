//! Typed unit arguments.
//!
//! The command line of a unit is parsed by `parse`, each raw string is converted according to
//! the type that the unit's interface declares, and arguments that depend on the data are kept
//! as delayed values until a chunk is available.

pub mod multibin;
pub mod parse;
pub mod spec;

use std::sync::Arc;

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::value::Value;

use multibin::{Delayed, HVal, Kind as ChainKind, NumSeq, SliceVal};
use parse::{Generic, Parsed, Raw};
use spec::{Case, Def, Interface, Kind, Nargs, Param, Type};

#[derive(Clone, Debug)]
pub enum Arg {
    None,
    Bool(bool),
    Count(u32),
    Str(String),
    Bytes(Vec<u8>),
    Int(BigInt),
    Float(f64),
    Seq(NumSeq),
    Slice(SliceVal),
    /// Any other value that a handler chain produced.
    Val(Value),
    List(Vec<Arg>),
    /// A handler chain that needs the data to be evaluated.
    Delayed(Arc<Delayed>),
    /// A slice whose bounds need the data to be evaluated.
    DelayedSlice { expression: String, intok: bool },
}

impl Arg {
    pub fn pending(&self) -> bool {
        match self {
            Arg::Delayed(_) | Arg::DelayedSlice { .. } => true,
            Arg::List(items) => items.iter().any(Arg::pending),
            _ => false,
        }
    }

    /// Evaluates a delayed argument for the given chunk.
    pub fn manifest(&self, chunk: &mut Chunk) -> Result<Arg> {
        match self {
            Arg::Delayed(delayed) => finish(delayed, delayed.evaluate(Some(chunk))?),
            Arg::DelayedSlice { expression, intok } => {
                multibin::sliceobj(expression, Some(chunk), *intok, false).map(Arg::Slice)
            }
            Arg::List(items) => items.iter().map(|a| a.manifest(chunk)).collect::<Result<Vec<_>>>().map(Arg::List),
            other => Ok(other.clone()),
        }
    }

    /// Whether Python would consider the value false.
    pub fn is_empty(&self) -> bool {
        match self {
            Arg::None => true,
            Arg::Bool(b) => !b,
            Arg::Count(n) => *n == 0,
            Arg::Str(s) => s.is_empty(),
            Arg::Bytes(b) => b.is_empty(),
            Arg::List(l) => l.is_empty(),
            Arg::Int(i) => i == &BigInt::from(0),
            _ => false,
        }
    }
}

fn finish(delayed: &Delayed, value: HVal) -> Result<Arg> {
    match delayed.kind {
        ChainKind::Binary => multibin::finish_binary(value, &delayed.expression).map(Arg::Bytes),
        // PYTHON_BUGS.md (pattern.md 9): the reference passes an integer to bytes(), which makes
        // that many zero bytes the pattern.
        ChainKind::RegExp => match value {
            multibin::HVal::V(crate::value::Value::Int(n)) | multibin::HVal::Seq(multibin::NumSeq::Repeat(n)) => {
                use num_traits::ToPrimitive;
                match n.to_usize() {
                    Some(size) if size <= 0x100_0000 => Ok(Arg::Bytes(vec![0u8; size])),
                    _ => Err(Error::Value("negative count or pattern too large".into())),
                }
            }
            value => multibin::finish_binary(value, &delayed.expression).map(Arg::Bytes),
        },
        ChainKind::Path => {
            let data = multibin::finish_binary(value, &delayed.expression)?;
            String::from_utf8(data).map(Arg::Str).map_err(|_| Error::argument("the path is not valid utf-8"))
        }
        ChainKind::Number { min, max } => multibin::finish_number(value, &delayed.expression, min, max).map(Arg::Int),
        ChainKind::NumSeq { typecheck } => match multibin::finish_numseq(value, &delayed.expression, typecheck)? {
            HVal::Seq(s) => Ok(Arg::Seq(s)),
            HVal::V(v) => Ok(Arg::Val(v)),
        },
    }
}

fn chain(text: &str, kind: ChainKind) -> Result<Arg> {
    let delayed = Delayed::parse(text, kind, false, None)?;
    match delayed.evaluate(None) {
        Ok(value) => finish(&delayed, value),
        Err(Error::TooLazy) => Ok(Arg::Delayed(Arc::new(delayed))),
        Err(e) => Err(e),
    }
}

fn number(text: &str, min: Option<i64>, max: Option<i64>) -> Result<Arg> {
    match chain(text, ChainKind::Number { min, max }) {
        Err(Error::Syntax(message)) => {
            let upper = text.to_ascii_uppercase();
            let digits = upper.strip_prefix("0X").unwrap_or(&upper);
            let digits = digits.strip_suffix('H').unwrap_or(digits);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::Syntax(message));
            }
            chain(&format!("0x{}", digits), ChainKind::Number { min, max })
        }
        other => other,
    }
}

/// Python's `float(text)`.
pub fn parse_float(text: &str) -> Result<f64> {
    let cleaned = text.trim().replace('_', "");
    cleaned
        .parse::<f64>()
        .map_err(|_| Error::Value(format!("could not convert string to float: {}", crate::value::str_repr(text))))
}

/// Converts one command line string according to the type of its parameter.
pub fn convert_argument(text: &str, ty: Type) -> Result<Arg> {
    convert(text, ty)
}

fn convert(text: &str, ty: Type) -> Result<Arg> {
    match ty {
        Type::Plain | Type::Custom(_) => Ok(Arg::Str(text.to_string())),
        Type::Str(Case::Keep) => Ok(Arg::Str(text.to_string())),
        Type::Str(Case::Lower) | Type::Str(Case::Fold) => Ok(Arg::Str(text.to_lowercase())),
        Type::Str(Case::Upper) => Ok(Arg::Str(text.to_uppercase())),
        Type::Binary => chain(text, ChainKind::Binary),
        Type::Path => chain(text, ChainKind::Path),
        Type::RegExp => chain(text, ChainKind::RegExp),
        Type::Number { min, max } => number(text, min, max),
        Type::NumSeq { typecheck } => chain(text, ChainKind::NumSeq { typecheck }),
        Type::Bounds { intok } => match multibin::sliceobj(text, None, intok, false) {
            Ok(slice) => Ok(Arg::Slice(slice)),
            Err(Error::TooLazy) => Ok(Arg::DelayedSlice { expression: text.to_string(), intok }),
            Err(e) => Err(e),
        },
        Type::Double => {
            let value = match text.strip_suffix('%') {
                Some(head) => parse_float(head.trim())? / 100.0,
                None => parse_float(text)?,
            };
            Ok(Arg::Float(value))
        }
    }
}

fn from_default(def: &Def, ty: Type) -> Result<Arg> {
    Ok(match def {
        Def::None | Def::Repr(_) => Arg::None,
        Def::Bool(b) => Arg::Bool(*b),
        Def::Int(text) => Arg::Int(text.parse::<BigInt>().map_err(|_| Error::Critical("invalid default".into()))?),
        Def::Float(f) => Arg::Float(*f),
        Def::Str(s) => convert(s, ty)?,
        Def::Bytes(b) => Arg::Bytes(b.to_vec()),
        Def::Enum(name) => Arg::Str(name.to_string()),
        Def::Slice(a, b, c) => {
            Arg::Slice(SliceVal::Slice(a.map(BigInt::from), b.map(BigInt::from), c.map(BigInt::from)))
        }
        Def::List(items) => Arg::List(items.iter().map(|d| from_default(d, ty)).collect::<Result<_>>()?),
    })
}

fn display_name(param: &Param) -> String {
    if !param.flags.is_empty() {
        param.flags.join("/")
    } else {
        param.metavar.unwrap_or(param.dest).to_string()
    }
}

fn check_choice(param: &Param, arg: &Arg) -> Result<()> {
    let (Some(choices), Arg::Str(value)) = (param.choices, arg) else { return Ok(()) };
    if choices.contains(&value.as_str()) {
        return Ok(());
    }
    Err(Error::Usage(format!(
        "argument {}: invalid choice: {} (choose from {})",
        display_name(param),
        crate::value::str_repr(value),
        choices.join(", ")
    )))
}

fn convert_checked(param: &Param, text: &str) -> Result<Arg> {
    let arg = convert(text, param.ty).map_err(|e| match e {
        Error::Usage(m) => Error::Usage(m),
        Error::NotImplemented(m) => Error::NotImplemented(m),
        other => Error::Usage(format!("argument {}: {}", display_name(param), other)),
    })?;
    // `asn1` converts its format name with `_format_name`, which maps a name to the choice that
    // it equals after case folding before argparse checks the choices.
    let arg = match (param.ty, param.choices, arg) {
        (Type::Custom("_format_name"), Some(choices), Arg::Str(value)) => {
            let folded = value.to_lowercase();
            match choices.iter().find(|choice| choice.to_lowercase() == folded) {
                Some(choice) => Arg::Str(choice.to_string()),
                None => Arg::Str(value),
            }
        }
        (_, _, arg) => arg,
    };
    check_choice(param, &arg)?;
    Ok(arg)
}

/// The arguments of a unit: the generic options and one value per parameter of its interface.
#[derive(Clone, Debug)]
pub struct Args {
    pub generic: Generic,
    pub interface: &'static Interface,
    values: IndexMap<&'static str, Arg>,
    /// The order in which delayed arguments are evaluated.
    order: Vec<&'static str>,
    pending: bool,
}

impl Args {
    pub fn from_command_line(interface: &'static Interface, argv: &[String]) -> Result<Args> {
        let parsed = parse::parse(interface, argv)?;
        // The unit nop ignores what it does not understand, so that prefixing a command with
        // it comments the command out.
        if !parsed.extras.is_empty() && interface.name != "nop" {
            return Err(Error::Usage(format!("unrecognized arguments: {}", parsed.extras.join(" "))));
        }
        Args::from_parsed(interface, parsed)
    }

    pub fn from_parsed(interface: &'static Interface, parsed: Parsed) -> Result<Args> {
        let mut values = IndexMap::new();
        for (index, param) in interface.params.iter().enumerate() {
            let raw = parsed.get(index);
            let arg = match (param.kind, raw) {
                (_, Some(Raw::Flag(b))) => Arg::Bool(*b),
                (_, Some(Raw::Count(n))) => Arg::Count(*n),
                (Kind::Count, None) => match param.default {
                    Def::Int(text) => Arg::Count(text.parse().unwrap_or(0)),
                    _ => Arg::Count(0),
                },
                (_, Some(Raw::One(text))) => convert_checked(param, text)?,
                (_, Some(Raw::Many(items))) => {
                    Arg::List(items.iter().map(|t| convert_checked(param, t)).collect::<Result<_>>()?)
                }
                (_, Some(Raw::Constant)) => from_default(&param.constant, param.ty)?,
                (_, Some(Raw::Default)) => match (&param.default, param.nargs) {
                    (Def::None, Nargs::ZeroOrMore) => Arg::List(Vec::new()),
                    (def, _) => from_default(def, param.ty)?,
                },
                (_, None) => from_default(&param.default, param.ty)?,
            };
            values.insert(param.dest, arg);
        }
        let mut order = parsed.order.clone();
        for param in interface.params {
            if !order.contains(&param.dest) {
                order.push(param.dest);
            }
        }
        let pending = values.values().any(Arg::pending);
        Ok(Args { generic: parsed.generic, interface, values, order, pending })
    }

    /// The arguments with every delayed value evaluated for the given chunk. Evaluating an
    /// argument can change the chunk, as the `cut` and `eat` handlers do.
    pub fn resolve(&self, chunk: &mut Chunk) -> Result<Args> {
        if !self.pending {
            return Ok(self.clone());
        }
        let mut resolved = self.clone();
        for name in &self.order {
            let Some(arg) = self.values.get(name) else { continue };
            if arg.pending() {
                let value = arg.manifest(chunk)?;
                resolved.values.insert(name, value);
            }
        }
        resolved.pending = false;
        Ok(resolved)
    }

    /// Writes a warning to the log of the unit; returns whether warnings are logged.
    pub fn log_warn(&self, message: impl AsRef<str>) -> bool {
        crate::log::log(self.interface.name, &self.generic, crate::log::Level::Warning, message.as_ref())
    }

    /// Writes a message that is shown with `-v`; returns whether such messages are logged.
    pub fn log_info(&self, message: impl AsRef<str>) -> bool {
        crate::log::log(self.interface.name, &self.generic, crate::log::Level::Info, message.as_ref())
    }

    /// Writes a message that is shown with `-vv`; returns whether such messages are logged.
    pub fn log_debug(&self, message: impl AsRef<str>) -> bool {
        crate::log::log(self.interface.name, &self.generic, crate::log::Level::Debug, message.as_ref())
    }

    /// Writes a failure to the log of the unit; returns whether failures are logged.
    pub fn log_fail(&self, message: impl AsRef<str>) -> bool {
        crate::log::log(self.interface.name, &self.generic, crate::log::Level::Failure, message.as_ref())
    }

    /// Whether messages of the levels that `-v` and `-vv` select are logged, for units that
    /// would have to compute something only to log it.
    pub fn logs(&self, level: crate::log::Level) -> bool {
        crate::log::enabled(&self.generic, level)
    }

    /// Whether any argument has to be evaluated against the data.
    pub fn is_pending(&self) -> bool {
        self.pending
    }

    pub fn get(&self, name: &str) -> &Arg {
        self.values.get(name).unwrap_or(&Arg::None)
    }

    pub fn set(&mut self, name: &'static str, value: Arg) {
        self.pending |= value.pending();
        self.values.insert(name, value);
    }

    pub fn names(&self) -> impl Iterator<Item = &&'static str> {
        self.values.keys()
    }

    fn mismatch(&self, name: &str, expected: &str) -> Error {
        Error::Critical(format!(
            "the argument {} of {} is not {}: {:?}",
            name,
            self.interface.name,
            expected,
            self.get(name)
        ))
    }

    pub fn flag(&self, name: &str) -> bool {
        !self.get(name).is_empty()
    }

    pub fn count(&self, name: &str) -> u32 {
        match self.get(name) {
            Arg::Count(n) => *n,
            Arg::Bool(true) => 1,
            Arg::Int(i) => i.to_u32().unwrap_or(0),
            _ => 0,
        }
    }

    pub fn opt_bytes(&self, name: &str) -> Result<Option<&[u8]>> {
        match self.get(name) {
            Arg::None => Ok(None),
            Arg::Bytes(b) => Ok(Some(b)),
            Arg::Str(s) => Ok(Some(s.as_bytes())),
            Arg::Seq(NumSeq::Bytes(b)) => Ok(Some(b)),
            _ => Err(self.mismatch(name, "a byte string")),
        }
    }

    pub fn bytes(&self, name: &str) -> Result<&[u8]> {
        self.opt_bytes(name)?.ok_or_else(|| self.mismatch(name, "a byte string"))
    }

    pub fn opt_str(&self, name: &str) -> Result<Option<&str>> {
        match self.get(name) {
            Arg::None => Ok(None),
            Arg::Str(s) => Ok(Some(s)),
            _ => Err(self.mismatch(name, "a string")),
        }
    }

    pub fn str(&self, name: &str) -> Result<&str> {
        self.opt_str(name)?.ok_or_else(|| self.mismatch(name, "a string"))
    }

    pub fn opt_int(&self, name: &str) -> Result<Option<BigInt>> {
        match self.get(name) {
            Arg::None => Ok(None),
            Arg::Int(i) => Ok(Some(i.clone())),
            Arg::Count(n) => Ok(Some(BigInt::from(*n))),
            Arg::Bool(b) => Ok(Some(BigInt::from(*b as u8))),
            Arg::Seq(NumSeq::Repeat(i)) => Ok(Some(i.clone())),
            _ => Err(self.mismatch(name, "an integer")),
        }
    }

    pub fn int(&self, name: &str) -> Result<BigInt> {
        self.opt_int(name)?.ok_or_else(|| self.mismatch(name, "an integer"))
    }

    pub fn opt_i64(&self, name: &str) -> Result<Option<i64>> {
        match self.opt_int(name)? {
            None => Ok(None),
            Some(i) => i.to_i64().map(Some).ok_or_else(|| Error::Value(format!("the argument {} is too large", name))),
        }
    }

    pub fn i64(&self, name: &str) -> Result<i64> {
        self.opt_i64(name)?.ok_or_else(|| self.mismatch(name, "an integer"))
    }

    pub fn opt_usize(&self, name: &str) -> Result<Option<usize>> {
        match self.opt_int(name)? {
            None => Ok(None),
            Some(i) => i
                .to_usize()
                .map(Some)
                .ok_or_else(|| Error::Value(format!("the argument {} has to be a non-negative integer of moderate size", name))),
        }
    }

    pub fn usize(&self, name: &str) -> Result<usize> {
        self.opt_usize(name)?.ok_or_else(|| self.mismatch(name, "an integer"))
    }

    pub fn opt_float(&self, name: &str) -> Result<Option<f64>> {
        match self.get(name) {
            Arg::None => Ok(None),
            Arg::Float(f) => Ok(Some(*f)),
            Arg::Int(i) => Ok(Some(crate::value::bigint_to_f64(i))),
            _ => Err(self.mismatch(name, "a number")),
        }
    }

    pub fn opt_slice(&self, name: &str) -> Result<Option<&SliceVal>> {
        match self.get(name) {
            Arg::None => Ok(None),
            Arg::Slice(s) => Ok(Some(s)),
            _ => Err(self.mismatch(name, "a slice")),
        }
    }

    /// The slices of a parameter that takes any number of them. A single integer stands for the
    /// slice that selects just that position.
    pub fn slices(&self, name: &str) -> Result<Vec<SliceVal>> {
        self.list(name)
            .iter()
            .map(|item| match item {
                Arg::Slice(s) => Ok(s.clone()),
                Arg::Int(i) => Ok(SliceVal::Slice(Some(i.clone()), Some(i + 1), Some(BigInt::from(1)))),
                _ => Err(self.mismatch(name, "a list of slices")),
            })
            .collect()
    }

    pub fn list(&self, name: &str) -> &[Arg] {
        match self.get(name) {
            Arg::List(items) => items,
            Arg::None => &[],
            other => std::slice::from_ref(other),
        }
    }
}
