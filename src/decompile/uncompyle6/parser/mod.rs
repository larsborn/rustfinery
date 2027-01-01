//! The parsers of uncompyle6: `parser.py` (`PythonParser`, `get_python_parser`, `parse`) and
//! `parsers/parse*.py` with their reduce checks (`parsers/reducecheck`).
//!
//! A [`PythonParser`] is the parser object that `get_python_parser` returns: the static grammar
//! of its class ([`crate::decompile::grammars::u6`], dumped from freshly constructed objects,
//! whose constructors only take debug flags) plus the state that the grammar customization
//! accumulates. Like in Python the object persists: the walker (`SourceWalker`) creates one
//! parser when it is constructed and uses it for every code object of the file, lambdas
//! included (uncompyle6 has no separate lambda parser); every [`parse`] adds the custom rules of
//! its tokens to the grammar, and rules, `new_rules` and `check_reduce` accumulate. Only
//! `gencomp` creates a fresh exec parser for comprehensions in the `lambda`/`listcomp` compile
//! modes.
//!
//! Before every [`parse`] the caller sets `insts`, `offset2inst_index` and `opc` from the
//! scanner (`build_ast` does `p.insts = scanner.insts` etc.; it sets `opc` only on the non-lambda
//! path, but no uncompyle6 parser reads `self.opc`).
//!
//! # Errors
//!
//! As in [`crate::decompile::decompyle3::parser`]: `ParserError` is [`Error::Syntax`] with the
//! text of `ParserError.__str__` (``"Parse error at or near `X' instruction at offset N\n"``),
//! `AssertionError` is `Error::Value("AssertionError: <message>")`, other exceptions have their
//! variants or prefixes (`AttributeError: `, `RuntimeError: `, `NameError: `, ...), unported
//! parts are [`Error::NotImplemented`]. `build_ast` catches exactly `ParserError` and
//! `AssertionError` ([`is_caught`]).
//!
//! Unlike decompyle3, only the reduce checks of the 3.7 and 3.8 parsers run inside
//! `try`/`except Exception` (an exception there becomes a `ParserError` at `tokens[last]`); the
//! exceptions of the checks of the other versions propagate as they are.
//!
//! # Classes
//!
//! The class decides the grammar (by its name) and the code (by [`Class`]); some `Single`
//! classes derive from the parser of another version (`Python26ParserSingle` is a
//! `Python2Parser`, for instance), which `get_python_parser` resolves.

pub mod heads;
pub mod p2;
pub mod p3;
pub mod p37base;
pub mod p38;
pub mod pyx;
pub mod reduce;
pub mod strings;
#[cfg(test)]
pub(crate) mod tests;

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::decompile::grammars;
use crate::decompile::scan::Inst;
use crate::decompile::spark::{Grammar, Parser};
use crate::decompile::tree::Node;
use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::dis::OpModule;

pub use crate::decompile::decompyle3::parser::Customize;
pub use crate::decompile::decompyle3::parser::{assertion, is_caught, ParseFailure, ParserError};
pub use reduce::Chk;

/// The behaviour (the Python class whose methods run) of a parser object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    P10,
    P11,
    P12,
    P13,
    P14,
    P15,
    P16,
    P21,
    P22,
    P23,
    P24,
    P25,
    P26,
    /// `Python2Parser` (the base class of `Python26ParserSingle`)
    P2,
    P27,
    P30,
    P31,
    P32,
    P33,
    P34,
    P35,
    P36,
    P37,
    P38,
}

impl Class {
    /// Whether the class derives from `Python3Parser` (3.0 to 3.6).
    pub fn is3(self) -> bool {
        (Class::P30..=Class::P36).contains(&self)
    }

    /// Whether the class derives from `Python2Parser` (1.0 to 2.7).
    pub fn is2(self) -> bool {
        self <= Class::P27
    }

    /// Whether the class derives from `Python37BaseParser`.
    pub fn is37(self) -> bool {
        self >= Class::P37
    }

    /// Whether the class derives from the one of a version (`Python25Parser` derives from
    /// `Python26Parser`, which derives from `Python2Parser`, ...).
    pub fn derives(self, base: Class) -> bool {
        use Class::*;
        let chain: &[Class] = match self {
            P10 => &[P10, P11, P12, P13, P14, P15, P21, P22, P23, P24, P25, P26, P2],
            P11 => &[P11, P12, P13, P14, P15, P21, P22, P23, P24, P25, P26, P2],
            P12 => &[P12, P13, P14, P15, P21, P22, P23, P24, P25, P26, P2],
            P13 => &[P13, P14, P15, P21, P22, P23, P24, P25, P26, P2],
            P14 => &[P14, P15, P21, P22, P23, P24, P25, P26, P2],
            P15 => &[P15, P21, P22, P23, P24, P25, P26, P2],
            P16 => &[P16, P21, P22, P23, P24, P25, P26, P2],
            P21 => &[P21, P22, P23, P24, P25, P26, P2],
            P22 => &[P22, P23, P24, P25, P26, P2],
            P23 => &[P23, P24, P25, P26, P2],
            P24 => &[P24, P25, P26, P2],
            P25 => &[P25, P26, P2],
            P26 => &[P26, P2],
            P2 => &[P2],
            P27 => &[P27, P2],
            P30 => &[P30, P31, P32],
            P31 => &[P31, P32],
            P32 => &[P32],
            P33 => &[P33, P32],
            P34 => &[P34, P33, P32],
            P35 => &[P35, P34, P33, P32],
            P36 => &[P36, P35, P34, P33, P32],
            P37 => &[P37],
            P38 => &[P38, P37],
        };
        chain.contains(&base)
    }
}

/// A parser object.
pub struct PythonParser {
    /// `insts`, set by the caller from the scanner before every parse.
    pub insts: Vec<Inst>,
    /// `offset2inst_index`, set by the caller from the scanner before every parse.
    pub offset2inst_index: HashMap<i64, usize>,
    /// `opc`, set by the caller from the scanner (not read by the parsers).
    pub opc: Option<&'static OpModule>,
    /// `version`: the first two numbers of the version.
    pub version: (u32, u32),
    /// The code that runs.
    pub class: Class,
    /// The name of the Python class of the object (which decides the grammar).
    pub class_name: &'static str,
    /// The grammar with its parse tables.
    pub grammar: Grammar,
    /// `new_rules`: the texts of the rules added by `add_unique_rule`.
    pub new_rules: HashSet<String>,
    /// `seen_ops`
    pub seen_ops: HashSet<String>,
    /// `seen_op_basenames`
    pub seen_op_basenames: HashSet<String>,
    /// `reduce_check_table`; `None` until the first customization creates it.
    pub reduce_check_table: Option<IndexMap<&'static str, Chk>>,
    /// `is_pypy` of `Python3Parser`, set by its customization.
    pub is_pypy: bool,
    /// `optional_nt` by name, refreshed from the grammar before every parse.
    optional: HashSet<Rc<str>>,
    /// The last parser error raised, for [`parse_typed`].
    last_error: Option<ParserError>,
}

/// `uncompyle6.parser.get_python_parser(version, compile_mode=..., is_pypy=...)`; `is_pypy` is
/// not used by uncompyle6 (the PyPy rules depend on the `"PyPy"` entry of `customize`).
pub fn get_python_parser(version: &[u32], compile_mode: &str, is_pypy: bool) -> Result<PythonParser> {
    let _ = is_pypy;
    let v = (version.first().copied().unwrap_or(0), version.get(1).copied().unwrap_or(0));
    let exec = compile_mode == "exec";
    let pick = |e: (&'static str, Class), s: (&'static str, Class)| if exec { e } else { s };
    use Class::*;
    let (class_name, class) = match v {
        (1, 0) => pick(("Python10Parser", P10), ("Python10ParserSingle", P10)),
        (1, 1) => pick(("Python11Parser", P11), ("Python11ParserSingle", P11)),
        (1, 2) => pick(("Python12Parser", P12), ("Python12ParserSingle", P12)),
        (1, 3) => pick(("Python13Parser", P13), ("Python13ParserSingle", P13)),
        (1, 4) => pick(("Python14Parser", P14), ("Python14ParserSingle", P14)),
        (1, 5) => pick(("Python15Parser", P15), ("Python15ParserSingle", P15)),
        (1, 6) => pick(("Python16Parser", P16), ("Python16ParserSingle", P16)),
        (2, 1) => pick(("Python21Parser", P21), ("Python21ParserSingle", P22)),
        (2, 2) => pick(("Python22Parser", P22), ("Python22ParserSingle", P23)),
        (2, 3) => pick(("Python23Parser", P23), ("Python23ParserSingle", P23)),
        (2, 4) => pick(("Python24Parser", P24), ("Python24ParserSingle", P24)),
        (2, 5) => pick(("Python25Parser", P25), ("Python25ParserSingle", P26)),
        (2, 6) => pick(("Python26Parser", P26), ("Python26ParserSingle", P2)),
        (2, 7) => pick(("Python27Parser", P27), ("Python27ParserSingle", P27)),
        (3, 0) => pick(("Python30Parser", P30), ("Python30ParserSingle", P30)),
        (3, 1) => pick(("Python31Parser", P31), ("Python31ParserSingle", P31)),
        (3, 2) => pick(("Python32Parser", P32), ("Python32ParserSingle", P32)),
        (3, 3) => pick(("Python33Parser", P33), ("Python33ParserSingle", P33)),
        (3, 4) => pick(("Python34Parser", P34), ("Python34ParserSingle", P34)),
        (3, 5) => pick(("Python35Parser", P35), ("Python35ParserSingle", P35)),
        (3, 6) => pick(("Python36Parser", P36), ("Python36ParserSingle", P36)),
        (3, 7) => pick(("Python37Parser", P37), ("Python37ParserSingle", P37)),
        (3, 8) => pick(("Python38Parser", P38), ("Python38ParserSingle", P38)),
        (0, _) | (1, _) | (2, 0) => {
            // no branch assigns `p`, and `p.version = version` fails
            return Err(Error::Value("AttributeError: 'NoneType' object has no attribute 'version'".into()));
        }
        _ => {
            return Err(Error::NotImplemented(format!(
                "the uncompyle6 parser Python{}Parser for Python {}.{}",
                if v.0 < 3 { "2" } else { "3" },
                v.0,
                v.1
            )))
        }
    };
    let (rules, list_like, optional, start) =
        grammars::u6::tables(class_name).ok_or_else(|| Error::NotImplemented(format!("the grammar of {}", class_name)))?;
    let grammar = Grammar::from_static(rules, list_like, optional, start);
    Ok(PythonParser {
        insts: Vec::new(),
        offset2inst_index: HashMap::new(),
        opc: None,
        version: v,
        class,
        class_name,
        grammar,
        new_rules: HashSet::new(),
        seen_ops: HashSet::new(),
        seen_op_basenames: HashSet::new(),
        reduce_check_table: None,
        is_pypy: false,
        optional: HashSet::new(),
        last_error: None,
    })
}

/// `uncompyle6.parser.parse(p, tokens, customize, code)`; `code` is not used.
pub fn parse(p: &mut PythonParser, tokens: &mut Vec<Node>, customize: &mut Customize, code: &Rc<Code>) -> Result<Node> {
    let _ = code;
    parse_tokens_of(p, tokens, customize)
}

/// [`parse`] without a code object.
pub fn parse_tokens_of(p: &mut PythonParser, tokens: &mut [Node], customize: &mut Customize) -> Result<Node> {
    p.last_error = None;
    p.customize_grammar_rules(tokens, customize)?;
    p.parse_tokens(tokens)
}

/// [`parse`] with the two exceptions that `build_ast` catches as typed values.
pub fn parse_typed(
    p: &mut PythonParser,
    tokens: &mut Vec<Node>,
    customize: &mut Customize,
    code: &Rc<Code>,
) -> std::result::Result<Node, ParseFailure> {
    parse(p, tokens, customize, code).map_err(|e| match e {
        Error::Syntax(m) => ParseFailure::Parser(p.last_error.take().unwrap_or(ParserError {
            token: None,
            offset: crate::decompile::tree::Offset::Str(m),
        })),
        Error::Value(m) if m.starts_with("AssertionError: ") => {
            ParseFailure::Assertion(m["AssertionError: ".len()..].to_string())
        }
        other => ParseFailure::Other(other),
    })
}

impl PythonParser {
    /// `customize_grammar_rules(tokens, customize)` of the class.
    pub fn customize_grammar_rules(&mut self, tokens: &mut [Node], customize: &mut Customize) -> Result<()> {
        match self.class {
            Class::P38 => p38::customize_grammar_rules38(self, tokens, customize),
            Class::P37 => p38::customize_grammar_rules37(self, tokens, customize),
            c if c.is3() => p3::customize_grammar_rules(self, tokens, customize),
            _ => p2::customize_grammar_rules(self, tokens, customize),
        }
    }

    /// `GenericParser.parse(tokens)`
    pub fn parse_tokens(&mut self, tokens: &[Node]) -> Result<Node> {
        self.optional = self.grammar.optional_nt.iter().map(|s| self.grammar.name_rc(*s)).collect();
        let grammar = std::mem::take(&mut self.grammar);
        let mut parser = Parser::new(grammar);
        let result = parser.parse(tokens, self);
        self.grammar = parser.grammar;
        result
    }

    /// `addRule(doc, nop_func)`: the rules get the name `p_func` (`nop_func.__name__[2:]`).
    pub fn add_rule(&mut self, doc: &str) -> Result<()> {
        self.grammar.add_rules(doc, "p_func")
    }

    /// `remove_rules(doc)`
    pub fn remove_rules(&mut self, doc: &str) {
        self.grammar.remove_rules(doc)
    }

    /// `check_reduce[lhs] = "AST"` (`true`) or another value (`false`).
    pub fn check(&mut self, lhs: &str, ast: bool) {
        use crate::decompile::spark::Check;
        self.grammar.set_check(lhs, if ast { Check::Ast } else { Check::NoAst });
    }

    /// `reduce_check_table[lhs] = fn`
    pub fn set_table(&mut self, lhs: &'static str, chk: Chk) {
        self.reduce_check_table.get_or_insert_with(IndexMap::new).insert(lhs, chk);
    }
}
