//! `parsers/parse_heads.py`: `PythonBaseParser`, the tree building (`nonterminal`), the choice
//! between ambiguous rules (`resolve`), the syntax error (`error`) and the helpers that add
//! custom rules only once (`add_unique_rule`, ...).

use std::rc::Rc;

use crate::decompile::spark::{Grammar, Hooks, Rule};
use crate::decompile::tree::{Node, Offset};
use crate::error::{Error, Result};
use crate::pylib::obj::Obj;

use super::py;
use super::{Customize, ParserError, PythonParser, Variant, COLLECT, KEEP_EPSILON, SINGLETON};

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
            let opname = rule.split("::=").next().unwrap_or("").trim();
            let opname = opname.to_string();
            self.add_unique_rule(rule, &opname, Obj::int(0), customize)?;
        }
        Ok(())
    }

    /// `add_unique_doc_rules(rules_str, customize)`
    pub fn add_unique_doc_rules(&mut self, rules_str: &str, customize: &mut Customize) -> Result<()> {
        let rules: Vec<&str> = rules_str.split('\n').map(|r| r.trim()).collect();
        self.add_unique_rules(&rules, customize)
    }

    /// `get_pos_kw(token)`: the low and the high byte of `token.attr`.
    pub fn get_pos_kw(&self, token: &Node) -> Result<(i64, i64)> {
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

    /// `off2inst(token)`
    pub fn off2inst(&self, token: &Node) -> Result<crate::decompile::scan::Inst> {
        let offset = py::off2int(token, false)?;
        let index = self.offset2inst_index.get(&offset).ok_or_else(|| Error::Key(offset.to_string()))?;
        py::inst(&self.insts, *index as i64)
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
            let format = |t: &crate::decompile::tree::Token| crate::decompile::decompyle3::tok::try_format(t, "", None);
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

    /// `ParserError(tokens[last], tokens[last].off2int(), ...)`, raised when a reduce check fails.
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
}

impl Hooks for PythonParser {
    fn typestring(&self, token: &Node) -> Rc<str> {
        token.kind()
    }

    /// `PythonBaseParser.nonterminal(nt, args)`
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

    /// `PythonBaseParser.resolve(list)`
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
        match self.variant {
            Variant::Exec38 | Variant::Exec38Pypy => super::full38::reduce_is_invalid(self, &lhs, &rhs, ast.as_deref(), tokens, first, last),
            Variant::Exec37 | Variant::Lambda38 | Variant::Lambda38Pypy => {
                super::base37::reduce_is_invalid(self, &lhs, &rhs, ast.as_deref(), tokens, first, last)
            }
            Variant::Lambda37 => {
                // `Python37ParserLambda.reduce_is_invalid`: only `call_kw` is checked
                if &*lhs == "call_kw" {
                    let mut nt = super::base37::ast_at(ast.as_deref(), 0)?;
                    while !nt.is_token() {
                        let c = py::child(&nt, 0)?;
                        if c.is("call_kw") {
                            return Ok(true);
                        }
                        nt = c;
                    }
                }
                Ok(false)
            }
        }
    }

    fn error(&mut self, tokens: Option<&[Node]>, index: Option<isize>) -> Error {
        self.parser_error(tokens, index)
    }
}
