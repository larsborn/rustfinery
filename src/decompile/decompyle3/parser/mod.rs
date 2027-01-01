//! The parsers of decompyle3: `parsers/parse_heads.py`, `parsers/main.py`, `p37`, `p38`,
//! `p38pypy`, `reduce_check`.
//!
//! A [`PythonParser`] is the parser object of one compile mode (`get_python_parser`): the
//! static grammar of its class ([`crate::decompile::grammars`]) plus the state that the grammar
//! customization accumulates. Like in Python, the object persists: the walker keeps one exec
//! parser for all code objects of a file and creates the lambda parser lazily on first use and
//! keeps it too; every [`parse`] adds the custom rules of its tokens to the grammar
//! (`customize_grammar_rules`), and rules, `new_rules`, `check_reduce` accumulate.
//!
//! Before every [`parse`] the caller sets `insts` and `offset2inst_index` from the scanner of
//! the code object being parsed (pysource does `p.insts = scanner.insts`), and for the exec
//! parser also `opc` (pysource sets `p.opc = scanner.opc` for the exec parser only; the lambda
//! parser never gets one, and a reduce check that reads `self.opc` then fails).
//!
//! # Errors
//!
//! [`parse`] returns the exceptions of Python as errors whose
//! [`crate::decompile::engine::message`] is `str(exception)`:
//! - `heads.ParserError` as [`Error::Syntax`] with the text of `ParserError.__str__`, for
//!   instance ``"Parse error at or near `LOAD_NAME' instruction at offset 4\n"``;
//! - `AssertionError` as `Error::Value("AssertionError: <message>")`;
//! - other exceptions (`IndexError`, `TypeError`, `RuntimeError`, ...) with their variants or
//!   prefixes as elsewhere in the crate;
//! - parts that are not ported as [`Error::NotImplemented`].
//!
//! pysource's `build_ast` catches exactly `ParserError` and `AssertionError`; [`is_caught`]
//! says whether an error is one of them. [`parse_typed`] gives the same result with the parser
//! error as a typed value.
//!
//! # Classes
//!
//! Ported are the exec and the lambda parsers of 3.7 (`p37`), 3.8 (`p38`) and 3.8 PyPy
//! (`p38pypy`, which runs the code of `p38` with the rule texts of the PyPy modules, see
//! [`strings`]); the other compile modes (`eval`, `expr`, `single`) return
//! [`Error::NotImplemented`] from [`get_python_parser`]. The rule texts are copied byte for byte
//! from the Python sources by `conformance/tools/decompile_parser_strings.py`, because they are
//! also the keys of `new_rules`.
//!
//! # Customize
//!
//! The values of `customize` are Python objects: `add_unique_rule` stores its `arg_count`, which
//! is an integer for most opcodes but the `attr` of the token for others (a tuple of four
//! integers for `MAKE_FUNCTION_*`, a code object for `LOAD_LISTCOMP`), so [`Customize`] maps to
//! [`Obj`].

pub mod base37;
pub mod full38;
pub mod heads;
pub mod lambda37;
pub mod lambda38;
pub mod py;
pub mod reduce_check;
pub mod strings;
#[cfg(test)]
pub(crate) mod tests;

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::decompile::grammars;
use crate::decompile::scan::Inst;
use crate::decompile::spark::{Grammar, Parser, Rule};
use crate::decompile::tree::{Node, Offset};
use crate::error::{Error, Result};
use crate::pylib::dis::OpModule;
use crate::pylib::obj::Obj;

pub use reduce_check::Chk;

/// The `customize` dictionary of the scanner and the parser: opcode names to the values that
/// the grammar customization stores (`arg_count`: an integer, or the `attr` of the token, which
/// can be a tuple or a code object).
pub type Customize = IndexMap<String, Obj>;

/// `compile_mode` of `get_python_parser`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompileMode {
    Exec,
    Lambda,
    Eval,
    Expr,
    Single,
}

/// The parser classes that are ported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// `p37.heads.Python37ParserExec`
    Exec37,
    /// `p37.heads.Python37ParserLambda`
    Lambda37,
    /// `p38.heads.Python38ParserExec`
    Exec38,
    /// `p38.heads.Python38ParserLambda`
    Lambda38,
    /// `p38pypy.heads.Python38PyPyParserExec`: the code of `Python38ParserExec` with the rule
    /// texts of `p38pypy`
    Exec38Pypy,
    /// `p38pypy.heads.Python38PyPyParserLambda`
    Lambda38Pypy,
}

impl Variant {
    /// The name of the Python class.
    pub fn class_name(self) -> &'static str {
        match self {
            Variant::Exec37 => "Python37ParserExec",
            Variant::Lambda37 => "Python37ParserLambda",
            Variant::Exec38 => "Python38ParserExec",
            Variant::Lambda38 => "Python38ParserLambda",
            Variant::Exec38Pypy => "Python38PyPyParserExec",
            Variant::Lambda38Pypy => "Python38PyPyParserLambda",
        }
    }
}

/// A literal of `p38/lambda_custom.py` by its line, or the one at the same place in
/// `p38pypy/lambda_custom.py` for the PyPy parsers.
pub(crate) fn lt(pypy: bool, line: &str, text38: &'static str) -> &'static str {
    if pypy {
        strings::p38pypy_lambda_custom(line)
    } else {
        text38
    }
}

/// A literal of `p38/full_custom.py` by its line, or the one at the same place in
/// `p38pypy/full_custom.py` for the PyPy parsers.
pub(crate) fn ft(pypy: bool, line: &str, text38: &'static str) -> &'static str {
    if pypy {
        strings::p38pypy_full_custom(line)
    } else {
        text38
    }
}

/// `parse_heads.ParserError`
#[derive(Clone, Debug)]
pub struct ParserError {
    /// The token at which the error was found; `None` prints as `None`.
    pub token: Option<Node>,
    /// `offset`: the offset of the token (an integer or a string such as `"10_12"`).
    pub offset: Offset,
}

impl ParserError {
    /// `str(error)`
    pub fn message(&self) -> String {
        let kind = match &self.token {
            Some(t) => t.kind().to_string(),
            None => "None".to_string(),
        };
        format!("Parse error at or near `{}' instruction at offset {}\n", kind, self.offset)
    }
}

impl From<ParserError> for Error {
    fn from(e: ParserError) -> Error {
        Error::Syntax(e.message())
    }
}

/// A failed parse, typed: the two exceptions that `build_ast` catches, or any other error.
#[derive(Debug)]
pub enum ParseFailure {
    Parser(ParserError),
    Assertion(String),
    Other(Error),
}

/// Whether `build_ast` catches an error of [`parse`]: `ParserError` or `AssertionError`.
pub fn is_caught(e: &Error) -> bool {
    match e {
        Error::Syntax(_) => true,
        Error::Value(m) => m.starts_with("AssertionError: "),
        _ => false,
    }
}

/// `AssertionError(message)`
pub fn assertion(message: &str) -> Error {
    Error::Value(format!("AssertionError: {}", message))
}

/// A parser object.
pub struct PythonParser {
    /// `insts`, set by the caller from the scanner before every parse.
    pub insts: Vec<Inst>,
    /// `offset2inst_index`, set by the caller from the scanner before every parse.
    pub offset2inst_index: HashMap<i64, usize>,
    /// `opc`, set by pysource for the exec parser only.
    pub opc: Option<&'static OpModule>,
    /// `is_lambda`
    pub is_lambda: bool,
    /// `version`
    pub version: (u32, u32),
    pub is_pypy: bool,
    pub variant: Variant,
    /// The grammar with its parse tables.
    pub grammar: Grammar,
    /// `start_symbol`
    pub start_symbol: &'static str,
    /// `new_rules`: the texts of the rules added by `add_unique_rule`.
    pub new_rules: HashSet<String>,
    /// `seen_ops`
    pub seen_ops: HashSet<String>,
    /// `seen_op_basenames`
    pub seen_op_basenames: HashSet<String>,
    /// `reduce_check_table`; `None` until the first customization creates it.
    pub reduce_check_table: Option<IndexMap<&'static str, Chk>>,
    /// `optional_nt` by name, refreshed from the grammar before every parse.
    optional: HashSet<Rc<str>>,
    /// The last parser error raised, for [`parse_typed`].
    last_error: Option<ParserError>,
}

/// `parse_heads.PythonBaseParser`: `collect`
const COLLECT: &[&str] =
    &["and_parts", "attributes", "add_consts", "dicts_unmap", "doms_end", "exprs", "kvlist", "kwargs", "lists", "or_parts", "stmts"];
/// `keep_epsilon`
const KEEP_EPSILON: &[&str] = &["kvlist_n", "kvlist"];
/// `singleton`
const SINGLETON: &[&str] = &["str", "store", "inplace_op"];

/// `parsers.main.get_python_parser(version, compile_mode=..., is_pypy=...)`
pub fn get_python_parser(version: (u32, u32), compile_mode: CompileMode, is_pypy: bool) -> Result<PythonParser> {
    if version < (3, 7) {
        return Err(Error::Value(format!("RuntimeError: Unsupported Python version ({}, {})", version.0, version.1)));
    }
    if version > (3, 8) {
        return Err(Error::Value(format!("RuntimeError: Version {}.{} is not supported.", version.0, version.1)));
    }
    let (variant, rules, list_like, optional, start): (Variant, _, _, _, _) = match (version, compile_mode, is_pypy) {
        ((3, 7), CompileMode::Exec, _) => (
            Variant::Exec37,
            grammars::d3_p37_exec::RULES,
            grammars::d3_p37_exec::LIST_LIKE,
            grammars::d3_p37_exec::OPTIONAL,
            grammars::d3_p37_exec::START,
        ),
        ((3, 7), CompileMode::Lambda, _) => (
            Variant::Lambda37,
            grammars::d3_p37_lambda::RULES,
            grammars::d3_p37_lambda::LIST_LIKE,
            grammars::d3_p37_lambda::OPTIONAL,
            grammars::d3_p37_lambda::START,
        ),
        ((3, 8), CompileMode::Exec, false) => (
            Variant::Exec38,
            grammars::d3_p38_exec::RULES,
            grammars::d3_p38_exec::LIST_LIKE,
            grammars::d3_p38_exec::OPTIONAL,
            grammars::d3_p38_exec::START,
        ),
        ((3, 8), CompileMode::Lambda, false) => (
            Variant::Lambda38,
            grammars::d3_p38_lambda::RULES,
            grammars::d3_p38_lambda::LIST_LIKE,
            grammars::d3_p38_lambda::OPTIONAL,
            grammars::d3_p38_lambda::START,
        ),
        ((3, 8), CompileMode::Exec, true) => (
            Variant::Exec38Pypy,
            grammars::d3_p38pypy_exec::RULES,
            grammars::d3_p38pypy_exec::LIST_LIKE,
            grammars::d3_p38pypy_exec::OPTIONAL,
            grammars::d3_p38pypy_exec::START,
        ),
        ((3, 8), CompileMode::Lambda, true) => (
            Variant::Lambda38Pypy,
            grammars::d3_p38pypy_lambda::RULES,
            grammars::d3_p38pypy_lambda::LIST_LIKE,
            grammars::d3_p38pypy_lambda::OPTIONAL,
            grammars::d3_p38pypy_lambda::START,
        ),
        _ => {
            return Err(Error::NotImplemented(format!(
                "the decompyle3 parser for Python {}.{}{} in compile mode {:?}",
                version.0,
                version.1,
                if is_pypy { " (PyPy)" } else { "" },
                compile_mode
            )))
        }
    };
    let grammar = Grammar::from_static(rules, list_like, optional, start);
    Ok(PythonParser {
        insts: Vec::new(),
        offset2inst_index: HashMap::new(),
        opc: None,
        is_lambda: false,
        version,
        is_pypy,
        variant,
        grammar,
        start_symbol: start,
        new_rules: HashSet::new(),
        seen_ops: HashSet::new(),
        seen_op_basenames: HashSet::new(),
        reduce_check_table: None,
        optional: HashSet::new(),
        last_error: None,
    })
}

/// `parsers.main.parse(p, tokens, customize, is_lambda)`
pub fn parse(p: &mut PythonParser, tokens: &mut Vec<Node>, customize: &mut Customize, is_lambda: bool) -> Result<Node> {
    let was_lambda = p.is_lambda;
    p.is_lambda = is_lambda;
    p.last_error = None;
    p.customize_grammar_rules(tokens, customize)?;
    let tree = p.parse_tokens(tokens)?;
    p.is_lambda = was_lambda;
    Ok(tree)
}

/// [`parse`] with the two exceptions that `build_ast` catches as typed values.
pub fn parse_typed(
    p: &mut PythonParser,
    tokens: &mut Vec<Node>,
    customize: &mut Customize,
    is_lambda: bool,
) -> std::result::Result<Node, ParseFailure> {
    parse(p, tokens, customize, is_lambda).map_err(|e| match e {
        Error::Syntax(m) => ParseFailure::Parser(p.last_error.take().unwrap_or(ParserError {
            token: None,
            offset: Offset::Str(m),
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
        match self.variant {
            Variant::Exec37 | Variant::Lambda37 => lambda37::customize_grammar_rules_lambda37(self, tokens, customize),
            Variant::Exec38 | Variant::Exec38Pypy => full38::customize_grammar_rules_full38(self, tokens, customize),
            Variant::Lambda38 | Variant::Lambda38Pypy => lambda38::customize_grammar_rules_lambda38(self, tokens, customize),
        }
    }

    /// `custom_classfunc_rule(opname, token, customize, next_token)` of the class.
    pub(crate) fn custom_classfunc_rule(
        &mut self,
        opname: &str,
        token: &Node,
        customize: &mut Customize,
        next_token: &Node,
    ) -> Result<()> {
        match self.variant {
            Variant::Exec37 | Variant::Lambda37 => self.custom_classfunc_rule_lambda37(opname, token, customize, next_token),
            Variant::Exec38 | Variant::Lambda38 | Variant::Exec38Pypy | Variant::Lambda38Pypy => self.custom_classfunc_rule_lambda38(opname, token, customize, next_token),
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

    /// The name of a rule as tuples of strings, for the reduce checks.
    pub(crate) fn rule_names(grammar: &Grammar, rule: &Rule) -> (Rc<str>, Vec<Rc<str>>) {
        (grammar.name_rc(rule.lhs), rule.rhs.iter().map(|s| grammar.name_rc(*s)).collect())
    }
}
