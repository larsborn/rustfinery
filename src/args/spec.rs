//! The description of a unit's command line interface.
//!
//! These types are instantiated by the generated table in `crate::generated::interfaces`, which
//! is derived from the argument parsers of the Python reference implementation.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Store,
    StoreTrue,
    StoreFalse,
    Count,
    Append,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nargs {
    /// Exactly one value (argparse `nargs=None`).
    One,
    /// At most one value (`?`).
    Optional,
    /// Any number of values (`*`).
    ZeroOrMore,
    /// At least one value (`+`).
    OneOrMore,
    /// Everything that remains on the command line (`...`).
    Remainder,
    /// A flag without a value.
    Zero,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Case {
    Keep,
    Lower,
    Upper,
    Fold,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Type {
    /// No conversion: the raw string.
    Plain,
    /// A multibin expression that yields a byte string.
    Binary,
    /// A multibin expression that never reads a file by default and yields a string.
    Path,
    /// A string, optionally case-converted.
    Str(Case),
    /// A Python expression that yields an integer, with optional bounds.
    Number { min: Option<i64>, max: Option<i64> },
    /// An integer, a byte string, or a sequence of integers.
    NumSeq { typecheck: bool },
    /// A regular expression in multibin syntax.
    RegExp,
    /// A slice in Python syntax whose parts are expressions.
    Bounds { intok: bool },
    /// A floating point number, optionally given as a percentage.
    Double,
    /// A conversion that is specific to one unit.
    Custom(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Def {
    None,
    Bool(bool),
    Int(&'static str),
    Float(f64),
    Str(&'static str),
    Bytes(&'static [u8]),
    List(&'static [Def]),
    Enum(&'static str),
    Slice(Option<i64>, Option<i64>, Option<i64>),
    Repr(&'static str),
}

#[derive(Clone, Copy, Debug)]
pub struct Param {
    pub dest: &'static str,
    pub flags: &'static [&'static str],
    pub kind: Kind,
    pub nargs: Nargs,
    pub ty: Type,
    pub default: Def,
    pub constant: Def,
    pub choices: Option<&'static [&'static str]>,
    pub required: bool,
    pub metavar: Option<&'static str>,
    pub help: Option<&'static str>,
    pub group: Option<u32>,
}

impl Param {
    pub fn positional(&self) -> bool {
        self.flags.is_empty()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Interface {
    pub name: &'static str,
    /// The module of the unit below `refinery.units`, for example `encoding.b64`.
    pub module: &'static str,
    pub doc: &'static str,
    pub reversible: bool,
    pub handles: bool,
    /// Whether the unit looks at all chunks of a frame at once.
    pub filter: bool,
    pub finish: bool,
    pub filter_everything: bool,
    pub params: &'static [Param],
}

impl Interface {
    pub fn category(&self) -> &'static str {
        self.module.split('.').next().unwrap_or("")
    }
}

/// The options that every unit has. They are not part of the generated table.
pub const GENERIC_HELP: &[(&str, &str)] = &[
    ("-h, --help", "Show this help message and exit."),
    ("-L, --lenient", "Increase the leniency, allowing partial results and ignoring more errors."),
    ("-Q, --quiet", "Disables all log output."),
    ("-v, --verbose", "Specify up to two times to increase log level."),
    ("-R, --reverse", "Use the reverse operation."),
    ("-T, --try", "Silence exceptions and return input data if no output would be produced."),
    ("-F, --iff", "Only apply unit if it can handle the input format. Specify twice to drop all other chunks."),
];
