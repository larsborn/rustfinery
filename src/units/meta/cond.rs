//! Conditional units: they keep the chunks that match a condition. In reverse mode, the
//! condition is negated. A port of `ConditionalUnit` and of `iff`, `iffc`, `iffs`.

use std::cmp::Ordering;

use num_bigint::BigInt;
use num_traits::Zero;

use crate::args::multibin::{self, Delayed, HVal, Kind, NumSeq, SliceVal};
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::{self, Value};

use super::util;

/// The part of a conditional unit that differs between them.
trait Condition {
    fn matches(&self, chunk: &mut Chunk, args: &Args) -> Result<bool>;
}

fn decide(matched: bool, wanted: bool, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
    if matched != wanted {
        if !args.flag("retain") {
            return Ok(());
        }
        data.set_visible(false)?;
    }
    out.pass(data);
    Ok(())
}

macro_rules! conditional {
    ($ty:ty) => {
        impl Unit for $ty {
            fn setup(&mut self, args: &mut Args) -> Result<()> {
                self.prepare(args)
            }

            fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
                let matched = self.matches(data, args)?;
                decide(matched, true, data, args, out)
            }

            fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
                let matched = self.matches(data, args)?;
                decide(matched, false, data, args, out)
            }
        }
    };
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Operator {
    Ge,
    Gt,
    Le,
    Lt,
    Eq,
    Ne,
    Contains,
    In,
}

/// Filters chunks depending on whether a Python expression evaluates to true; without an
/// expression, empty chunks are removed.
#[derive(Default)]
pub struct Iff {
    lhs: Option<String>,
    rhs: Option<(String, Operator)>,
}

/// Evaluates one side of a comparison: a port of calling a `DelayedNumSeqArgument` that also
/// accepts floating point numbers and strings.
fn operand(expression: &str, chunk: &mut Chunk) -> Result<Value> {
    let chain = Delayed::parse(expression, Kind::NumSeq { typecheck: true }, false, None)?;
    let value = chain.evaluate(Some(chunk))?;
    Ok(match multibin::finish_numseq(value, expression, false)? {
        HVal::Seq(NumSeq::Repeat(i)) => Value::Int(i),
        HVal::Seq(NumSeq::Bytes(b)) => Value::Bytes(b),
        HVal::Seq(NumSeq::List(items)) => Value::List(items.into_iter().map(Value::Int).collect()),
        HVal::Seq(NumSeq::Lazy(..)) => {
            return Err(Error::NotImplemented("comparing an unbounded sequence in iff".into()));
        }
        HVal::V(v @ (Value::Float(_) | Value::Str(_) | Value::List(_) | Value::Tuple(_) | Value::Dict(_))) => v,
        HVal::V(v) => {
            return Err(Error::argument(format!(
                "The value computed from {} is of type {} but the unit requested an integer or a sequence of integers.",
                expression,
                v.type_name()
            )));
        }
    })
}

fn ordered(lhs: &Value, rhs: &Value, symbol: &str, accept: fn(Ordering) -> bool) -> Result<bool> {
    match value::compare(lhs, rhs) {
        Ok(Some(ordering)) => Ok(accept(ordering)),
        Ok(None) => Ok(false),
        Err(_) => Err(Error::Type(format!(
            "'{}' not supported between instances of '{}' and '{}'",
            symbol,
            lhs.type_name(),
            rhs.type_name()
        ))),
    }
}

/// Whether the container contains the item. An integer is its own infinite repetition in the
/// reference implementation, so it contains itself.
fn contains(container: &Value, item: &Value) -> Result<bool> {
    if matches!(container, Value::Int(_)) {
        if value::equals(container, item) {
            return Ok(true);
        }
        // PYTHON_BUGS.md: the reference implementation never terminates here.
        return Err(Error::Type("argument of type 'int' is not iterable".into()));
    }
    value::contains(container, item)
}

impl Iff {
    fn prepare(&mut self, args: &mut Args) -> Result<()> {
        let mut tokens = Vec::new();
        for token in args.list("expression") {
            match token {
                Arg::Str(s) => tokens.push(s.clone()),
                other => return Err(Error::Critical(format!("invalid expression token: {:?}", other))),
            }
        }
        let lhs = tokens.join(" ");
        self.lhs = if lhs.is_empty() { None } else { Some(lhs) };
        let operators = [
            ("ge", Operator::Ge),
            ("gt", Operator::Gt),
            ("le", Operator::Le),
            ("lt", Operator::Lt),
            ("eq", Operator::Eq),
            ("ne", Operator::Ne),
            ("ct", Operator::Contains),
            ("iN", Operator::In),
        ];
        let mut given = Vec::new();
        for (name, operator) in operators {
            if let Some(rhs) = args.opt_str(name)? {
                given.push((rhs.to_string(), operator));
            }
        }
        if !given.is_empty() {
            if self.lhs.is_none() {
                return Err(Error::Value("Comparison operator with empty left hand side.".into()));
            }
            if given.len() > 1 {
                return Err(Error::Value("Only one comparison operation can be specified.".into()));
            }
        }
        self.rhs = given.pop();
        Ok(())
    }
}

impl Condition for Iff {
    fn matches(&self, chunk: &mut Chunk, _args: &Args) -> Result<bool> {
        let Some(lhs) = &self.lhs else { return Ok(!chunk.data.is_empty()) };
        let Some((rhs, operator)) = &self.rhs else { return Ok(util::evaluate(lhs, chunk)?.truthy()) };
        let lhs = operand(lhs, chunk)?;
        // An empty right hand side is not evaluated: the comparison is with the empty string.
        let rhs = if rhs.is_empty() { Value::Str(String::new()) } else { operand(rhs, chunk)? };
        match operator {
            Operator::Ge => ordered(&lhs, &rhs, ">=", |o| o != Ordering::Less),
            Operator::Gt => ordered(&lhs, &rhs, ">", |o| o == Ordering::Greater),
            Operator::Le => ordered(&lhs, &rhs, "<=", |o| o != Ordering::Greater),
            Operator::Lt => ordered(&lhs, &rhs, "<", |o| o == Ordering::Less),
            Operator::Eq => Ok(value::equals(&lhs, &rhs)),
            Operator::Ne => Ok(!value::equals(&lhs, &rhs)),
            Operator::Contains => contains(&lhs, &rhs),
            Operator::In => contains(&rhs, &lhs),
        }
    }
}

conditional!(Iff);

/// Filters chunks depending on whether their size is within any of the given bounds.
#[derive(Default)]
pub struct Iffc;

impl Iffc {
    fn prepare(&mut self, args: &mut Args) -> Result<()> {
        if args.list("bounds").is_empty() {
            return Err(Error::Value("cannot filter for size without specifying any bounds".into()));
        }
        Ok(())
    }
}

impl Condition for Iffc {
    fn matches(&self, chunk: &mut Chunk, args: &Args) -> Result<bool> {
        let length = BigInt::from(chunk.data.len());
        for bounds in args.list("bounds") {
            match bounds {
                Arg::Int(i) | Arg::Slice(SliceVal::Int(i)) => {
                    if &length == i {
                        return Ok(true);
                    }
                }
                Arg::Slice(SliceVal::Slice(start, stop, step)) => {
                    let a = start.clone().unwrap_or_default();
                    let t = step.clone().filter(|t| !t.is_zero()).unwrap_or_else(|| BigInt::from(1));
                    // A stop of zero is no stop at all, like a missing one.
                    let below = stop.as_ref().filter(|b| !b.is_zero()).map_or(true, |b| &length <= b);
                    if a <= length && below && ((&length - &a) % &t).is_zero() {
                        return Ok(true);
                    }
                }
                _ => {}
            }
        }
        Ok(false)
    }
}

conditional!(Iffc);

/// Filters chunks depending on whether they contain a given binary substring.
#[derive(Default)]
pub struct Iffs;

impl Iffs {
    fn prepare(&mut self, _args: &mut Args) -> Result<()> {
        Ok(())
    }
}

fn find(haystack: &[u8], needle: &[u8], nocase: bool) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    if nocase {
        // A case-insensitive search for bytes only folds the letters of ASCII.
        haystack.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
    } else {
        haystack.windows(needle.len()).any(|w| w == needle)
    }
}

impl Condition for Iffs {
    fn matches(&self, chunk: &mut Chunk, args: &Args) -> Result<bool> {
        Ok(find(&chunk.data, args.bytes("needle")?, args.flag("nocase")))
    }
}

conditional!(Iffs);

/// Filters chunks depending on whether they match a regular expression: a port of `iffx`.
#[derive(Default)]
pub struct Iffx {
    /// The last compiled expression; the argument can depend on the chunk.
    cache: std::cell::RefCell<Option<(Vec<u8>, crate::pyre::Regex)>>,
}

impl Iffx {
    fn prepare(&mut self, _args: &mut Args) -> Result<()> {
        Ok(())
    }
}

/// The flags of a `RegexUnit`: without `-M`, a dot matches line breaks; with it, caret and
/// dollar match at line breaks instead.
fn regex_flags(args: &Args) -> crate::pyre::Flags {
    use crate::pyre::Flags;
    let mut flags = if args.flag("multiline") { Flags::MULTILINE } else { Flags::DOTALL };
    if args.flag("ignorecase") {
        flags |= Flags::IGNORECASE;
    }
    flags
}

impl Condition for Iffx {
    fn matches(&self, chunk: &mut Chunk, args: &Args) -> Result<bool> {
        let pattern = args.bytes("regex")?;
        let mut cache = self.cache.borrow_mut();
        if cache.as_ref().map_or(true, |(p, _)| p.as_slice() != pattern) {
            let regex = crate::pyre::Regex::new(pattern, regex_flags(args))?;
            *cache = Some((pattern.to_vec(), regex));
        }
        let (_, regex) = cache.as_ref().expect("compiled above");
        let data = &chunk.data;
        Ok(if args.flag("fullmatch") {
            regex.fullmatch(data, 0, usize::MAX).is_some()
        } else {
            regex.search(data, 0, usize::MAX).is_some()
        })
    }
}

conditional!(Iffx);

/// Filters chunks depending on whether they match any of the named patterns: a port of `iffp`.
#[derive(Default)]
pub struct Iffp {
    patterns: Vec<&'static crate::patterns::Pattern>,
}

impl Iffp {
    fn prepare(&mut self, args: &mut Args) -> Result<()> {
        let mut patterns = Vec::new();
        for name in args.list("patterns") {
            let Arg::Str(name) = name else {
                return Err(Error::Critical(format!("invalid pattern name: {:?}", name)));
            };
            let pattern = crate::patterns::formats()
                .get(name)
                .or_else(|| crate::patterns::indicators().get(name))
                .ok_or_else(|| Error::Key(crate::value::str_repr(name)))?;
            patterns.push(pattern);
        }
        self.patterns = patterns;
        Ok(())
    }
}

impl Condition for Iffp {
    fn matches(&self, chunk: &mut Chunk, args: &Args) -> Result<bool> {
        let partial = args.flag("partial");
        for pattern in &self.patterns {
            let regex = pattern.bin()?;
            let hit = if partial {
                regex.match_at(&chunk.data, 0, usize::MAX).is_some()
            } else {
                regex.fullmatch(&chunk.data, 0, usize::MAX).is_some()
            };
            if hit {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

conditional!(Iffp);

/// Filters chunks depending on their file type: a port of `iffid`.
#[derive(Default)]
pub struct Iffid {
    patterns: Vec<crate::id::Fmt>,
}

impl Iffid {
    fn prepare(&mut self, args: &mut Args) -> Result<()> {
        let mut patterns = Vec::new();
        for name in args.list("pattern") {
            let Arg::Str(name) = name else {
                return Err(Error::Critical(format!("invalid file type: {:?}", name)));
            };
            let needle = crate::patterns::normalize_to_identifier(name).to_lowercase();
            let format = crate::id::FORMATS
                .iter()
                .copied()
                .find(|f| f.name() == name.as_str())
                .or_else(|| crate::id::FORMATS.iter().copied().find(|f| f.name().to_lowercase() == needle))
                .ok_or_else(|| Error::Value(format!("Could not transform {} into Fmt", name)))?;
            patterns.push(format);
        }
        self.patterns = patterns;
        Ok(())
    }
}

impl Condition for Iffid {
    fn matches(&self, chunk: &mut Chunk, args: &Args) -> Result<bool> {
        let Some(t) = crate::id::try_get_structured_data_type(&chunk.data)? else { return Ok(false) };
        args.log_info(format!("computed: {}", t));
        if args.logs(crate::log::Level::Debug) {
            let names: Vec<String> = self.patterns.iter().map(|p| format!("<Fmt.{}>", p.name())).collect();
            args.log_debug(format!("expected: [{}]", names.join(", ")));
        }
        Ok(self.patterns.iter().any(|p| p.le(t)))
    }
}

conditional!(Iffid);
