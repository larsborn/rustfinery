//! `uncompyle6.parser.PythonParser`: the tree building (`nonterminal`), the choice between
//! ambiguous rules (`resolve`), the syntax error (`error`) and the helpers that add custom rules
//! only once (`add_unique_rule`, ...).

use std::rc::Rc;

use crate::decompile::spark::{Grammar, Hooks, Rule};
use crate::decompile::tree::{Node, Offset};
use crate::error::{Error, Result};
use crate::pylib::obj::Obj;

use super::pyx as py;
use super::{assertion, Class, Customize, ParserError, PythonParser};

/// `PythonParser.collect`
const COLLECT: &[&str] = &[
    "_come_froms",
    "_stmts",
    "attributes",
    "add_consts",
    "come_froms",
    "except_stmts",
    "exprlist",
    "importlist",
    "key_value_pairs",
    "kvlist",
    "kwargs",
    "l_stmts",
    "stmts",
    "print_items",
    "imports_cont",
    "kvlist_n",
    "come_from_loops",
    "importlist37",
    "args_store",
];
/// `keep_epsilon`
const KEEP_EPSILON: &[&str] = &["kvlist_n", "kvlist"];
/// `singleton`
const SINGLETON: &[&str] = &["str", "store", "_stmts", "suite_stmts_opt", "inplace_op", "add_value"];

impl PythonParser {
    /// `add_unique_rule(rule, opname, arg_count, customize)`
    pub fn add_unique_rule(&mut self, rule: &str, opname: &str, arg_count: Obj, customize: &mut Customize) -> Result<()> {
        if !self.new_rules.contains(rule) {
            self.new_rules.insert(rule.to_string());
            self.add_rule(rule)?;
            customize.insert(opname.to_string(), arg_count);
        }
        Ok(())
    }

    /// `add_unique_rules(rules, customize)`
    pub fn add_unique_rules(&mut self, rules: &[&str], customize: &mut Customize) -> Result<()> {
        for rule in rules {
            if rule.is_empty() {
                continue;
            }
            let opname = rule.split("::=").next().unwrap_or("").trim().to_string();
            self.add_unique_rule(rule, &opname, Obj::int(0), customize)?;
        }
        Ok(())
    }

    /// `add_unique_doc_rules(rules_str, customize)`
    pub fn add_unique_doc_rules(&mut self, rules_str: &str, customize: &mut Customize) -> Result<()> {
        let rules: Vec<&str> = rules_str.split('\n').map(py_strip).collect();
        self.add_unique_rules(&rules, customize)
    }

    /// `get_pos_kw(token)`: the low and the high byte of `token.attr`.
    pub fn get_pos_kw(&self, token: &Node) -> Result<(i64, i64)> {
        if !(token.kind().starts_with("CALL_FUNCTION") || token.kind().starts_with("CALL_METHOD")) {
            return Err(assertion(""));
        }
        let attr = py::attr(token)?;
        let v = py::index_int(&attr).ok_or_else(|| {
            Error::Type(format!("unsupported operand type(s) for &: '{}' and 'int'", attr.type_name()))
        })?;
        use num_bigint::BigInt;
        use num_traits::ToPrimitive;
        let mask = BigInt::from(0xFF);
        let low: BigInt = &v & &mask;
        let shifted: BigInt = &v >> 8usize;
        let high: BigInt = shifted & &mask;
        Ok((low.to_i64().unwrap_or(0), high.to_i64().unwrap_or(0)))
    }

    /// Builds the exception of `error(tokens, index)`.
    fn parser_error(&mut self, tokens: Option<&[Node]>, index: Option<isize>) -> Error {
        let (Some(tokens), Some(index)) = (tokens, index) else {
            // `range(None, -1, -1)`
            return Error::Type("'NoneType' object cannot be interpreted as an integer".into());
        };
        let mut start: i64 = -1;
        let mut k = index as i64;
        while k > -1 {
            start = k;
            match py::tok(tokens, k) {
                Ok(t) => {
                    if t.linestart().is_some_and(|l| l != 0) {
                        break;
                    }
                }
                Err(e) => return e,
            }
            k -= 1;
        }
        if start >= 0 {
            // "Instruction context:", printed to the latin-1 stdout of refinery's NoLogging
            let format = |t: &crate::decompile::tree::Token| crate::decompile::uncompyle6::tok::try_format(t, "", None);
            if let Err(e) = crate::decompile::engine::print_error_context(tokens, index, &format) {
                return e;
            }
        }
        let e = if start >= 0 {
            match py::tok(tokens, index as i64) {
                Ok(t) => {
                    let offset = t.offset().unwrap_or(Offset::Int(-1));
                    ParserError { token: Some(t), offset }
                }
                Err(e) => return e,
            }
        } else {
            ParserError { token: None, offset: Offset::Int(-1) }
        };
        self.last_error = Some(e.clone());
        e.into()
    }

    /// `ParserError(tokens[last], tokens[last].off2int(), ...)`, raised when a reduce check of
    /// the 3.7+ parsers fails.
    pub(crate) fn check_failed(&mut self, tokens: &[Node], last: i64) -> Error {
        let t = match py::tok(tokens, last) {
            Ok(t) => t,
            Err(e) => return e,
        };
        let offset = match py::off2int(&t, true) {
            Ok(o) => o,
            Err(e) => return e,
        };
        let e = ParserError { token: Some(t), offset: Offset::Int(offset) };
        self.last_error = Some(e.clone());
        e.into()
    }

    /// The name of a rule as strings, for the reduce checks.
    pub(crate) fn rule_names(grammar: &Grammar, rule: &Rule) -> (Rc<str>, Vec<Rc<str>>) {
        (grammar.name_rc(rule.lhs), rule.rhs.iter().map(|s| grammar.name_rc(*s)).collect())
    }
}

/// `str.strip()`
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace())
}

impl Hooks for PythonParser {
    fn typestring(&self, token: &Node) -> Rc<str> {
        token.kind()
    }

    /// `PythonParser.nonterminal(nt, args)`
    fn nonterminal(&mut self, nt: &str, args: Vec<Node>) -> Result<Node> {
        let n = args.len();
        if COLLECT.contains(&nt) && n > 1 {
            let rv = if args[0].is_token() { Node::tree(nt, vec![args[0].clone()]) } else { args[0].clone() };
            if rv.is_empty() && !KEEP_EPSILON.contains(&nt) {
                return Ok(args[1].clone());
            }
            rv.push(args[1].clone());
            return Ok(rv);
        }
        if n == 1 && SINGLETON.contains(&&*args[0].kind()) {
            let inner = &args[0];
            if inner.is_token() {
                return Err(Error::Type("object of type 'Token' has no len()".into()));
            }
            return Ok(Node::tree(nt, inner.children()));
        }
        if n == 1 && self.optional.contains(nt) {
            return Ok(args[0].clone());
        }
        Ok(Node::tree(nt, args))
    }

    /// `PythonParser.resolve(rule)`
    fn resolve(&self, names: &[Rc<str>]) -> Result<Rc<str>> {
        let has = |x: &str| names.iter().any(|n| &**n == x);
        if names.len() == 2 && has("function_def") && has("assign") {
            return Ok(Rc::from("function_def"));
        }
        if has("grammar") && has("expr") {
            return Ok(Rc::from("expr"));
        }
        names.first().cloned().ok_or_else(py::index_error)
    }

    fn reduce_is_invalid(
        &mut self,
        grammar: &Grammar,
        rule: &Rule,
        ast: Option<Vec<Node>>,
        tokens: &[Node],
        first: usize,
        last: usize,
    ) -> Result<bool> {
        let (lhs, rhs) = PythonParser::rule_names(grammar, rule);
        let ast = ast.as_deref();
        match self.class {
            Class::P38 => super::p38::reduce_is_invalid38(self, &lhs, &rhs, ast, tokens, first as i64, last as i64),
            Class::P37 => super::p38::reduce_is_invalid37(self, &lhs, &rhs, ast, tokens, first as i64, last as i64),
            c if c.is3() => super::p3::reduce_is_invalid(self, &lhs, &rhs, ast, tokens, first as i64, last as i64),
            _ => super::p2::reduce_is_invalid(self, &lhs, &rhs, ast, tokens, first as i64, last as i64),
        }
    }

    fn error(&mut self, tokens: Option<&[Node]>, index: Option<isize>) -> Error {
        self.parser_error(tokens, index)
    }
}
