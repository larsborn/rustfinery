//! Python expressions for the unit `alu`.
//!
//! The expressions of `alu` call functions that the unit defines (`R(x, 3)`), and the result of
//! each arithmetic operation is reduced to the precision of the unit. The evaluator in
//! `crate::pyexpr` offers neither, so this is a parser of its own; the operations on values are
//! the ones of `crate::value` and `crate::pyexpr`.

use std::cmp::Ordering;

use num_bigint::BigInt;
use num_traits::Num;

use crate::error::{Error, Result};
use crate::pyexpr;
use crate::value::{self, Value};

#[derive(Clone, Debug)]
enum Tok {
    Value(Value),
    Name(String),
    Op(&'static str),
    End,
}

const OPERATORS: &[&str] = &[
    "**", "//", "<<", ">>", "<=", ">=", "==", "!=", "+", "-", "*", "/", "%", "@", "&", "|", "^", "~", "<", ">", "(",
    ")", "[", "]", ",", ":", ".", "=",
];

fn syntax(message: impl Into<String>) -> Error {
    Error::Syntax(message.into())
}

fn number(source: &[u8], start: usize) -> Result<(Tok, usize)> {
    let digits = |at: usize, accept: &dyn Fn(u8) -> bool| {
        let mut end = at;
        while end < source.len() && (accept(source[end]) || source[end] == b'_') {
            end += 1;
        }
        end
    };
    let clean = |a: usize, b: usize| -> String {
        source[a..b].iter().filter(|c| **c != b'_').map(|c| *c as char).collect()
    };
    let radix = match (source[start], source.get(start + 1).map(u8::to_ascii_lowercase)) {
        (b'0', Some(b'x')) => 16,
        (b'0', Some(b'o')) => 8,
        (b'0', Some(b'b')) => 2,
        _ => 10,
    };
    if radix != 10 {
        let end = digits(start + 2, &|c| (c as char).is_digit(radix));
        let text = clean(start + 2, end);
        let v = BigInt::from_str_radix(&text, radix).map_err(|_| syntax("invalid number"))?;
        return Ok((Tok::Value(Value::Int(v)), end));
    }
    let mut end = digits(start, &|c| c.is_ascii_digit());
    let mut float = false;
    if source.get(end) == Some(&b'.') {
        float = true;
        end = digits(end + 1, &|c| c.is_ascii_digit());
    }
    if matches!(source.get(end), Some(b'e' | b'E')) {
        let mut k = end + 1;
        if matches!(source.get(k), Some(b'+' | b'-')) {
            k += 1;
        }
        let stop = digits(k, &|c| c.is_ascii_digit());
        if stop > k {
            float = true;
            end = stop;
        }
    }
    let text = clean(start, end);
    if float {
        let v: f64 = text.parse().map_err(|_| syntax("invalid number"))?;
        return Ok((Tok::Value(Value::Float(v)), end));
    }
    if text.len() > 1 && text.starts_with('0') && text.bytes().any(|c| c != b'0') {
        return Err(syntax("leading zeros in decimal integer literals are not permitted"));
    }
    let v = text.parse::<BigInt>().map_err(|_| syntax("invalid number"))?;
    Ok((Tok::Value(Value::Int(v)), end))
}

fn string(source: &[u8], start: usize, raw: bool) -> Result<(Vec<u8>, usize)> {
    let quote = source[start];
    let mut out = Vec::new();
    let mut k = start + 1;
    loop {
        let c = *source.get(k).ok_or_else(|| syntax("unterminated string literal"))?;
        k += 1;
        if c == quote {
            return Ok((out, k));
        }
        if c == b'\n' {
            return Err(syntax("unterminated string literal"));
        }
        if c != b'\\' {
            out.push(c);
            continue;
        }
        let e = *source.get(k).ok_or_else(|| syntax("unterminated string literal"))?;
        k += 1;
        if raw {
            out.push(b'\\');
            out.push(e);
            continue;
        }
        match e {
            b'n' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'r' => out.push(b'\r'),
            b'0' => out.push(0),
            b'a' => out.push(7),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'v' => out.push(11),
            b'\\' | b'\'' | b'"' => out.push(e),
            b'x' => {
                let digits = source.get(k..k + 2).and_then(|d| std::str::from_utf8(d).ok());
                let v = digits.and_then(|d| u8::from_str_radix(d, 16).ok()).ok_or_else(|| syntax("invalid \\x escape"))?;
                out.push(v);
                k += 2;
            }
            other => {
                out.push(b'\\');
                out.push(other);
            }
        }
    }
}

fn tokenize(source: &str) -> Result<Vec<Tok>> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut k = 0;
    while k < bytes.len() {
        let c = bytes[k];
        if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
            k += 1;
            continue;
        }
        if c.is_ascii_digit() || (c == b'.' && bytes.get(k + 1).map_or(false, u8::is_ascii_digit)) {
            let (token, end) = number(bytes, k)?;
            if bytes.get(end).map_or(false, |c| c.is_ascii_alphanumeric() || *c == b'_') {
                return Err(syntax("invalid number"));
            }
            tokens.push(token);
            k = end;
            continue;
        }
        if c == b'\'' || c == b'"' {
            let (data, end) = string(bytes, k, false)?;
            tokens.push(Tok::Value(Value::Bytes(data)));
            k = end;
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 {
            let mut end = k;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] >= 0x80) {
                end += 1;
            }
            let name = &source[k..end];
            if matches!(bytes.get(end), Some(b'\'' | b'"')) && name.len() <= 2 {
                let lower = name.to_ascii_lowercase();
                if matches!(lower.as_str(), "b" | "r" | "u" | "br" | "rb") {
                    let (data, stop) = string(bytes, end, lower.contains('r'))?;
                    tokens.push(Tok::Value(Value::Bytes(data)));
                    k = stop;
                    continue;
                }
            }
            tokens.push(match name {
                "True" => Tok::Value(Value::Bool(true)),
                "False" => Tok::Value(Value::Bool(false)),
                "None" => Tok::Value(Value::None),
                _ => Tok::Name(name.to_string()),
            });
            k = end;
            continue;
        }
        match OPERATORS.iter().find(|op| bytes[k..].starts_with(op.as_bytes())) {
            Some(op) => {
                tokens.push(Tok::Op(op));
                k += op.len();
            }
            None => return Err(syntax(format!("unexpected character in expression: {:?}", c as char))),
        }
    }
    tokens.push(Tok::End);
    Ok(tokens)
}

#[derive(Clone, Debug)]
pub enum Node {
    Const(Value),
    Name(String),
    Unary(&'static str, Box<Node>),
    Binary(&'static str, Box<Node>, Box<Node>),
    BoolOp(bool, Vec<Node>),
    Compare(Box<Node>, Vec<(&'static str, Node)>),
    IfElse(Box<Node>, Box<Node>, Box<Node>),
    Call(String, Vec<Node>, Vec<(String, Node)>),
    Subscript(Box<Node>, Box<Node>),
    Slice(Option<Box<Node>>, Option<Box<Node>>, Option<Box<Node>>),
    List(Vec<Node>),
    Tuple(Vec<Node>),
    /// The value of the node, reduced with the mask of the unit.
    Masked(Box<Node>),
}

const KEYWORDS: &[&str] = &[
    "and", "or", "not", "if", "else", "in", "is", "lambda", "for", "await", "yield", "async", "def", "class", "return",
    "import", "from", "while", "with", "as", "pass", "del", "global", "nonlocal", "assert", "raise", "try", "except",
    "finally", "break", "continue", "elif",
];

struct Parser {
    tokens: Vec<Tok>,
    position: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.tokens[self.position]
    }

    fn next(&mut self) -> Tok {
        let token = self.tokens[self.position].clone();
        if self.position + 1 < self.tokens.len() {
            self.position += 1;
        }
        token
    }

    fn is_op(&self, op: &str) -> bool {
        matches!(self.peek(), Tok::Op(o) if *o == op)
    }

    fn is_word(&self, word: &str) -> bool {
        matches!(self.peek(), Tok::Name(n) if n == word)
    }

    fn eat_op(&mut self, op: &str) -> bool {
        let found = self.is_op(op);
        if found {
            self.next();
        }
        found
    }

    fn eat_word(&mut self, word: &str) -> bool {
        let found = self.is_word(word);
        if found {
            self.next();
        }
        found
    }

    fn expect_op(&mut self, op: &str) -> Result<()> {
        if self.eat_op(op) {
            Ok(())
        } else {
            Err(syntax(format!("expected {:?} in expression", op)))
        }
    }

    fn any_op(&mut self, ops: &[&'static str]) -> Option<&'static str> {
        let found = ops.iter().copied().find(|op| self.is_op(op))?;
        self.next();
        Some(found)
    }

    fn test(&mut self) -> Result<Node> {
        let body = self.or_test()?;
        if self.eat_word("if") {
            let condition = self.or_test()?;
            if !self.eat_word("else") {
                return Err(syntax("expected 'else' after 'if' expression"));
            }
            let orelse = self.test()?;
            return Ok(Node::IfElse(Box::new(condition), Box::new(body), Box::new(orelse)));
        }
        Ok(body)
    }

    fn or_test(&mut self) -> Result<Node> {
        let mut items = vec![self.and_test()?];
        while self.eat_word("or") {
            items.push(self.and_test()?);
        }
        Ok(if items.len() == 1 { items.pop().unwrap() } else { Node::BoolOp(false, items) })
    }

    fn and_test(&mut self) -> Result<Node> {
        let mut items = vec![self.not_test()?];
        while self.eat_word("and") {
            items.push(self.not_test()?);
        }
        Ok(if items.len() == 1 { items.pop().unwrap() } else { Node::BoolOp(true, items) })
    }

    fn not_test(&mut self) -> Result<Node> {
        if self.eat_word("not") {
            return Ok(Node::Unary("not", Box::new(self.not_test()?)));
        }
        self.comparison()
    }

    fn comparison(&mut self) -> Result<Node> {
        let first = self.bit_or()?;
        let mut rest = Vec::new();
        loop {
            let op = if let Some(op) = self.any_op(&["<=", ">=", "==", "!=", "<", ">"]) {
                op
            } else if self.eat_word("in") {
                "in"
            } else if self.is_word("not") && matches!(self.tokens.get(self.position + 1), Some(Tok::Name(n)) if n == "in") {
                self.next();
                self.next();
                "not in"
            } else if self.eat_word("is") {
                if self.eat_word("not") {
                    "is not"
                } else {
                    "is"
                }
            } else {
                break;
            };
            rest.push((op, self.bit_or()?));
        }
        Ok(if rest.is_empty() { first } else { Node::Compare(Box::new(first), rest) })
    }

    fn binary(&mut self, ops: &[&'static str], operand: fn(&mut Parser) -> Result<Node>) -> Result<Node> {
        let mut left = operand(self)?;
        while let Some(op) = self.any_op(ops) {
            let right = operand(self)?;
            left = Node::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn bit_or(&mut self) -> Result<Node> {
        self.binary(&["|"], Parser::bit_xor)
    }

    fn bit_xor(&mut self) -> Result<Node> {
        self.binary(&["^"], Parser::bit_and)
    }

    fn bit_and(&mut self) -> Result<Node> {
        self.binary(&["&"], Parser::shift)
    }

    fn shift(&mut self) -> Result<Node> {
        self.binary(&["<<", ">>"], Parser::sum)
    }

    fn sum(&mut self) -> Result<Node> {
        self.binary(&["+", "-"], Parser::term)
    }

    fn term(&mut self) -> Result<Node> {
        self.binary(&["*", "//", "/", "%", "@"], Parser::factor)
    }

    fn factor(&mut self) -> Result<Node> {
        if let Some(op) = self.any_op(&["+", "-", "~"]) {
            return Ok(Node::Unary(op, Box::new(self.factor()?)));
        }
        self.power()
    }

    fn power(&mut self) -> Result<Node> {
        let left = self.primary()?;
        if self.eat_op("**") {
            let right = self.factor()?;
            return Ok(Node::Binary("**", Box::new(left), Box::new(right)));
        }
        Ok(left)
    }

    fn primary(&mut self) -> Result<Node> {
        let mut node = self.atom()?;
        loop {
            if self.eat_op("(") {
                let Node::Name(name) = node else {
                    return Err(syntax("only named functions can be called in this expression"));
                };
                let mut args = Vec::new();
                let mut kwargs = Vec::new();
                while !self.is_op(")") {
                    let keyword = match (self.peek(), self.tokens.get(self.position + 1)) {
                        (Tok::Name(key), Some(Tok::Op("="))) => Some(key.clone()),
                        _ => None,
                    };
                    match keyword {
                        Some(key) => {
                            self.next();
                            self.next();
                            kwargs.push((key, self.test()?));
                        }
                        None => args.push(self.test()?),
                    }
                    if !self.eat_op(",") {
                        break;
                    }
                }
                self.expect_op(")")?;
                node = Node::Call(name, args, kwargs);
            } else if self.eat_op("[") {
                let index = self.subscript()?;
                self.expect_op("]")?;
                node = Node::Subscript(Box::new(node), Box::new(index));
            } else if self.is_op(".") {
                return Err(syntax("attribute access is not supported in this expression"));
            } else {
                return Ok(node);
            }
        }
    }

    fn subscript(&mut self) -> Result<Node> {
        let mut items = Vec::new();
        let mut tuple = false;
        loop {
            let mut parts: [Option<Box<Node>>; 3] = [None, None, None];
            let mut slice = false;
            for k in 0..3 {
                if !self.is_op(":") && !self.is_op("]") && !self.is_op(",") {
                    parts[k] = Some(Box::new(self.test()?));
                }
                if k < 2 && self.eat_op(":") {
                    slice = true;
                } else {
                    break;
                }
            }
            let [a, b, c] = parts;
            items.push(if slice {
                Node::Slice(a, b, c)
            } else {
                *a.ok_or_else(|| syntax("invalid subscript"))?
            });
            if self.eat_op(",") {
                tuple = true;
                if self.is_op("]") {
                    break;
                }
            } else {
                break;
            }
        }
        Ok(if tuple { Node::Tuple(items) } else { items.pop().unwrap() })
    }

    fn sequence(&mut self, close: &str) -> Result<(Vec<Node>, bool)> {
        let mut items = Vec::new();
        let mut comma = false;
        while !self.is_op(close) {
            items.push(self.test()?);
            if self.eat_op(",") {
                comma = true;
            } else {
                break;
            }
        }
        self.expect_op(close)?;
        Ok((items, comma))
    }

    fn atom(&mut self) -> Result<Node> {
        match self.next() {
            Tok::Value(Value::Bytes(mut data)) => {
                // adjacent string literals are one string
                while let Tok::Value(Value::Bytes(more)) = self.peek() {
                    data.extend_from_slice(more);
                    self.next();
                }
                Ok(Node::Const(Value::Bytes(data)))
            }
            Tok::Value(v) => Ok(Node::Const(v)),
            Tok::Name(name) => {
                if KEYWORDS.contains(&name.as_str()) {
                    return Err(syntax(format!("unexpected keyword {} in expression", name)));
                }
                Ok(Node::Name(name))
            }
            Tok::Op("(") => {
                let (mut items, comma) = self.sequence(")")?;
                Ok(if items.len() == 1 && !comma { items.pop().unwrap() } else { Node::Tuple(items) })
            }
            Tok::Op("[") => Ok(Node::List(self.sequence("]")?.0)),
            token => Err(syntax(format!("unexpected token in expression: {:?}", token))),
        }
    }
}

/// Reduces the result of each arithmetic operation that can leave the range of the mask, like
/// `ArithmeticReducer` of the reference implementation does.
fn reduce(node: Node) -> Node {
    let b = |n: Box<Node>| Box::new(reduce(*n));
    let o = |n: Option<Box<Node>>| n.map(|n| Box::new(reduce(*n)));
    let l = |items: Vec<Node>| items.into_iter().map(reduce).collect::<Vec<_>>();
    match node {
        Node::Unary(op, a) => {
            let node = Node::Unary(op, b(a));
            if op == "not" {
                node
            } else {
                Node::Masked(Box::new(node))
            }
        }
        Node::Binary(op, x, y) => {
            let node = Node::Binary(op, b(x), b(y));
            if matches!(op, "+" | "*" | "-" | "<<" | "**") {
                Node::Masked(Box::new(node))
            } else {
                node
            }
        }
        Node::BoolOp(and, items) => Node::BoolOp(and, l(items)),
        Node::Compare(first, rest) => Node::Compare(b(first), rest.into_iter().map(|(op, n)| (op, reduce(n))).collect()),
        Node::IfElse(x, y, z) => Node::IfElse(b(x), b(y), b(z)),
        Node::Call(name, args, kwargs) => {
            Node::Call(name, l(args), kwargs.into_iter().map(|(k, n)| (k, reduce(n))).collect())
        }
        Node::Subscript(x, y) => Node::Subscript(b(x), b(y)),
        Node::Slice(x, y, z) => Node::Slice(o(x), o(y), o(z)),
        Node::List(items) => Node::List(l(items)),
        Node::Tuple(items) => Node::Tuple(l(items)),
        other => other,
    }
}

/// The variables and functions that an expression can use.
pub trait Scope {
    fn variable(&self, name: &str) -> Option<Value>;
    /// Calls a function of the scope; `None` if the scope has no function of that name.
    fn call(&self, name: &str, args: &[Value]) -> Option<Result<Value>>;
}

pub struct Expression {
    root: Node,
    mask: Option<Value>,
}

impl Expression {
    /// Parses the expression. With a mask, the result of each arithmetic operation is reduced
    /// by it.
    pub fn parse(source: &str, mask: Option<&BigInt>) -> Result<Expression> {
        let mut parser = Parser { tokens: tokenize(source.trim())?, position: 0 };
        let mut root = parser.test()?;
        if parser.is_op(",") {
            let mut items = vec![root];
            while parser.eat_op(",") {
                if matches!(parser.peek(), Tok::End) {
                    break;
                }
                items.push(parser.test()?);
            }
            root = Node::Tuple(items);
        }
        if !matches!(parser.peek(), Tok::End) {
            return Err(syntax(format!("The provided expression could not be parsed: {}", source)));
        }
        let root = if mask.is_some() { reduce(root) } else { root };
        Ok(Expression { root, mask: mask.map(|m| Value::Int(m.clone())) })
    }

    pub fn eval(&self, scope: &dyn Scope) -> Result<Value> {
        self.node(&self.root, scope)
    }

    fn node(&self, node: &Node, scope: &dyn Scope) -> Result<Value> {
        match node {
            Node::Const(v) => Ok(v.clone()),
            Node::Name(name) => {
                scope.variable(name).ok_or_else(|| Error::Value(format!("name '{}' is not defined", name)))
            }
            Node::Masked(inner) => {
                let v = self.node(inner, scope)?;
                pyexpr::binary("&", &v, self.mask.as_ref().unwrap())
            }
            Node::Unary(op, a) => {
                let a = self.node(a, scope)?;
                match *op {
                    "-" => value::negate(&a),
                    "~" => value::invert(&a),
                    "+" => match a {
                        Value::Bool(b) => Ok(Value::int(b as u8)),
                        Value::Int(_) | Value::Float(_) => Ok(a),
                        other => Err(Error::Type(format!("bad operand type for unary +: '{}'", other.type_name()))),
                    },
                    _ => Ok(Value::Bool(!a.truthy())),
                }
            }
            Node::Binary(op, a, b) => {
                let a = self.node(a, scope)?;
                let b = self.node(b, scope)?;
                // the matrix product is exclusive or, as everywhere in refinery expressions
                pyexpr::binary(if *op == "@" { "^" } else { op }, &a, &b)
            }
            Node::BoolOp(and, items) => {
                let mut last = Value::None;
                for item in items {
                    last = self.node(item, scope)?;
                    if last.truthy() != *and {
                        break;
                    }
                }
                Ok(last)
            }
            Node::Compare(first, rest) => {
                let mut left = self.node(first, scope)?;
                for (op, node) in rest {
                    let right = self.node(node, scope)?;
                    if !compare(op, &left, &right)? {
                        return Ok(Value::Bool(false));
                    }
                    left = right;
                }
                Ok(Value::Bool(true))
            }
            Node::IfElse(condition, body, orelse) => {
                if self.node(condition, scope)?.truthy() {
                    self.node(body, scope)
                } else {
                    self.node(orelse, scope)
                }
            }
            Node::Call(name, args, kwargs) => {
                let args: Vec<Value> = args.iter().map(|a| self.node(a, scope)).collect::<Result<_>>()?;
                let kwargs: Vec<(String, Value)> =
                    kwargs.iter().map(|(k, v)| Ok((k.clone(), self.node(v, scope)?))).collect::<Result<_>>()?;
                if kwargs.is_empty() {
                    if let Some(result) = scope.call(name, &args) {
                        return result;
                    }
                }
                if let Some(v) = scope.variable(name) {
                    return Err(Error::Type(format!("'{}' object is not callable", v.type_name())));
                }
                pyexpr::call_builtin(name, &args, &kwargs)
            }
            Node::Subscript(a, index) => {
                let a = self.node(a, scope)?;
                let index = self.node(index, scope)?;
                value::subscript(&a, &index)
            }
            Node::Slice(a, b, c) => {
                let part = |n: &Option<Box<Node>>| match n {
                    Some(n) => self.node(n, scope),
                    None => Ok(Value::None),
                };
                Ok(Value::Slice(Box::new((part(a)?, part(b)?, part(c)?))))
            }
            Node::List(items) => Ok(Value::List(items.iter().map(|i| self.node(i, scope)).collect::<Result<_>>()?)),
            Node::Tuple(items) => Ok(Value::Tuple(items.iter().map(|i| self.node(i, scope)).collect::<Result<_>>()?)),
        }
    }
}

fn compare(op: &str, a: &Value, b: &Value) -> Result<bool> {
    let identical = |a: &Value, b: &Value| {
        matches!((a, b), (Value::None, Value::None))
            || (std::mem::discriminant(a) == std::mem::discriminant(b) && value::equals(a, b))
    };
    Ok(match op {
        "==" => value::equals(a, b),
        "!=" => !value::equals(a, b),
        "in" => value::contains(b, a)?,
        "not in" => !value::contains(b, a)?,
        "is" => identical(a, b),
        "is not" => !identical(a, b),
        "<" => value::compare(a, b)? == Some(Ordering::Less),
        ">" => value::compare(a, b)? == Some(Ordering::Greater),
        "<=" => matches!(value::compare(a, b)?, Some(Ordering::Less | Ordering::Equal)),
        _ => matches!(value::compare(a, b)?, Some(Ordering::Greater | Ordering::Equal)),
    })
}
