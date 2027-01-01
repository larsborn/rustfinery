//! A parser and evaluator for the subset of Python expressions that refinery arguments use.
//!
//! The reference implementation evaluates numeric arguments with Python's `eval`. This module
//! implements the expression grammar (no statements, no lambdas, no comprehensions) with Python
//! semantics for unbounded integers, floats, strings, byte strings, lists and tuples.

use std::collections::BTreeSet;

use num_bigint::BigInt;
use num_traits::{Num, One, Signed, ToPrimitive, Zero};

use crate::error::{Error, Result};
use crate::value::{self, Value};

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Int(BigInt),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    Name(String),
    Op(&'static str),
    End,
}

const OPERATORS: &[&str] = &[
    "**", "//", "<<", ">>", "<=", ">=", "==", "!=", "+", "-", "*", "/", "%", "@", "&", "|", "^", "~",
    "...", "<", ">", "(", ")", "[", "]", "{", "}", ",", ":", ".", "=",
];

fn syntax(message: impl Into<String>) -> Error {
    Error::Syntax(format!("The provided expression could not be parsed: {}", message.into()))
}

fn tokenize(source: &str) -> Result<Vec<Tok>> {
    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c.is_ascii_digit() || (c == '.' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit()) {
            let (tok, next) = number(&chars, i)?;
            tokens.push(tok);
            i = next;
            continue;
        }
        if c == '\'' || c == '"' {
            let (tok, next) = string(&chars, i, "")?;
            tokens.push(tok);
            i = next;
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            if i < chars.len() && (chars[i] == '\'' || chars[i] == '"') {
                let prefix = word.to_ascii_lowercase();
                if matches!(prefix.as_str(), "b" | "r" | "u" | "br" | "rb") {
                    let (tok, next) = string(&chars, i, &prefix)?;
                    tokens.push(tok);
                    i = next;
                    continue;
                }
            }
            tokens.push(Tok::Name(word));
            continue;
        }
        let rest: String = chars[i..chars.len().min(i + 3)].iter().collect();
        match OPERATORS.iter().find(|op| rest.starts_with(**op)) {
            Some(op) => {
                tokens.push(Tok::Op(op));
                i += op.len();
            }
            None => return Err(syntax(format!("unexpected character {:?}", c))),
        }
    }
    tokens.push(Tok::End);
    Ok(tokens)
}

fn number(chars: &[char], start: usize) -> Result<(Tok, usize)> {
    let mut i = start;
    if chars[i] == '0' && i + 1 < chars.len() {
        let radix = match chars[i + 1].to_ascii_lowercase() {
            'x' => 16,
            'o' => 8,
            'b' => 2,
            _ => 0,
        };
        if radix != 0 {
            i += 2;
            let begin = i;
            while i < chars.len() && (chars[i].is_digit(radix) || chars[i] == '_') {
                i += 1;
            }
            let digits: String = chars[begin..i].iter().filter(|c| **c != '_').collect();
            if digits.is_empty() || (i < chars.len() && (chars[i].is_alphanumeric())) {
                return Err(syntax("invalid integer literal"));
            }
            let v = BigInt::from_str_radix(&digits, radix).map_err(|_| syntax("invalid integer literal"))?;
            return Ok((Tok::Int(v), i));
        }
    }
    let begin = i;
    let mut is_float = false;
    while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '_') {
        i += 1;
    }
    if i < chars.len() && chars[i] == '.' {
        is_float = true;
        i += 1;
        while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '_') {
            i += 1;
        }
    }
    if i < chars.len() && (chars[i] == 'e' || chars[i] == 'E') {
        let mut j = i + 1;
        if j < chars.len() && (chars[j] == '+' || chars[j] == '-') {
            j += 1;
        }
        if j < chars.len() && chars[j].is_ascii_digit() {
            is_float = true;
            i = j;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
        }
    }
    let text: String = chars[begin..i].iter().filter(|c| **c != '_').collect();
    if i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
        return Err(syntax("invalid decimal literal"));
    }
    if is_float {
        let v: f64 = text.parse().map_err(|_| syntax("invalid float literal"))?;
        Ok((Tok::Float(v), i))
    } else {
        if text.len() > 1 && text.starts_with('0') && text.chars().any(|c| c != '0') {
            return Err(syntax("leading zeros in decimal integer literals are not permitted"));
        }
        let v = BigInt::from_str_radix(&text, 10).map_err(|_| syntax("invalid integer literal"))?;
        Ok((Tok::Int(v), i))
    }
}

fn string(chars: &[char], start: usize, prefix: &str) -> Result<(Tok, usize)> {
    let quote = chars[start];
    let raw = prefix.contains('r');
    let bytes = prefix.contains('b');
    let triple = chars.len() >= start + 3 && chars[start + 1] == quote && chars[start + 2] == quote;
    let mut i = start + if triple { 3 } else { 1 };
    let mut text = String::new();
    let mut data: Vec<u8> = Vec::new();
    let push = |c: char, text: &mut String, data: &mut Vec<u8>| -> Result<()> {
        if bytes {
            if (c as u32) > 0x7F {
                return Err(syntax("bytes can only contain ASCII literal characters"));
            }
            data.push(c as u8);
        } else {
            text.push(c);
        }
        Ok(())
    };
    loop {
        if i >= chars.len() {
            return Err(syntax("unterminated string literal"));
        }
        let c = chars[i];
        if c == quote {
            if !triple {
                i += 1;
                break;
            }
            if i + 2 < chars.len() && chars[i + 1] == quote && chars[i + 2] == quote {
                i += 3;
                break;
            }
        }
        if c == '\\' && i + 1 < chars.len() {
            let n = chars[i + 1];
            if raw {
                push('\\', &mut text, &mut data)?;
                push(n, &mut text, &mut data)?;
                i += 2;
                continue;
            }
            i += 2;
            let simple = match n {
                'n' => Some('\n'),
                'r' => Some('\r'),
                't' => Some('\t'),
                'a' => Some('\x07'),
                'b' => Some('\x08'),
                'f' => Some('\x0C'),
                'v' => Some('\x0B'),
                '\\' => Some('\\'),
                '\'' => Some('\''),
                '"' => Some('"'),
                _ => None,
            };
            if let Some(s) = simple {
                push(s, &mut text, &mut data)?;
                continue;
            }
            if n == '\n' {
                continue;
            }
            let hex = |count: usize, at: usize| -> Result<u32> {
                if at + count > chars.len() {
                    return Err(syntax("truncated escape sequence"));
                }
                let digits: String = chars[at..at + count].iter().collect();
                u32::from_str_radix(&digits, 16).map_err(|_| syntax("invalid escape sequence"))
            };
            match n {
                'x' => {
                    let v = hex(2, i)?;
                    i += 2;
                    if bytes {
                        data.push(v as u8);
                    } else {
                        text.push(char::from_u32(v).unwrap());
                    }
                }
                'u' | 'U' if !bytes => {
                    let count = if n == 'u' { 4 } else { 8 };
                    let v = hex(count, i)?;
                    i += count;
                    text.push(char::from_u32(v).ok_or_else(|| syntax("invalid unicode escape"))?);
                }
                '0'..='7' => {
                    let mut v = n.to_digit(8).unwrap();
                    let mut count = 1;
                    while count < 3 && i < chars.len() && chars[i].is_digit(8) {
                        v = v * 8 + chars[i].to_digit(8).unwrap();
                        i += 1;
                        count += 1;
                    }
                    if bytes {
                        data.push(v as u8);
                    } else {
                        text.push(char::from_u32(v).unwrap());
                    }
                }
                other => {
                    push('\\', &mut text, &mut data)?;
                    push(other, &mut text, &mut data)?;
                }
            }
            continue;
        }
        push(c, &mut text, &mut data)?;
        i += 1;
    }
    Ok((if bytes { Tok::Bytes(data) } else { Tok::Str(text) }, i))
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
    Call(Box<Node>, Vec<Node>, Vec<(String, Node)>),
    Subscript(Box<Node>, Box<Node>),
    Slice(Option<Box<Node>>, Option<Box<Node>>, Option<Box<Node>>),
    Attribute(Box<Node>, String),
    List(Vec<Node>),
    Tuple(Vec<Node>),
    Dict(Vec<(Node, Node)>),
}

struct Parser {
    tokens: Vec<Tok>,
    pos: usize,
}

const KEYWORDS: &[&str] = &["and", "or", "not", "in", "is", "if", "else", "None", "True", "False", "lambda", "for"];

impl Parser {
    fn peek(&self) -> &Tok {
        &self.tokens[self.pos]
    }

    fn next(&mut self) -> Tok {
        let t = self.tokens[self.pos].clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        t
    }

    fn is_op(&self, op: &str) -> bool {
        matches!(self.peek(), Tok::Op(o) if *o == op)
    }

    fn is_word(&self, word: &str) -> bool {
        matches!(self.peek(), Tok::Name(n) if n == word)
    }

    fn eat_op(&mut self, op: &str) -> bool {
        if self.is_op(op) {
            self.next();
            true
        } else {
            false
        }
    }

    fn eat_word(&mut self, word: &str) -> bool {
        if self.is_word(word) {
            self.next();
            true
        } else {
            false
        }
    }

    fn expect_op(&mut self, op: &str) -> Result<()> {
        if self.eat_op(op) {
            Ok(())
        } else {
            Err(syntax(format!("expected '{}'", op)))
        }
    }

    fn expression(&mut self) -> Result<Node> {
        let body = self.or_test()?;
        if self.eat_word("if") {
            let test = self.or_test()?;
            if !self.eat_word("else") {
                return Err(syntax("expected 'else' after 'if' expression"));
            }
            let orelse = self.expression()?;
            return Ok(Node::IfElse(Box::new(test), Box::new(body), Box::new(orelse)));
        }
        Ok(body)
    }

    fn or_test(&mut self) -> Result<Node> {
        let first = self.and_test()?;
        if !self.is_word("or") {
            return Ok(first);
        }
        let mut items = vec![first];
        while self.eat_word("or") {
            items.push(self.and_test()?);
        }
        Ok(Node::BoolOp(false, items))
    }

    fn and_test(&mut self) -> Result<Node> {
        let first = self.not_test()?;
        if !self.is_word("and") {
            return Ok(first);
        }
        let mut items = vec![first];
        while self.eat_word("and") {
            items.push(self.not_test()?);
        }
        Ok(Node::BoolOp(true, items))
    }

    fn not_test(&mut self) -> Result<Node> {
        if self.eat_word("not") {
            return Ok(Node::Unary("not", Box::new(self.not_test()?)));
        }
        self.comparison()
    }

    fn comparison(&mut self) -> Result<Node> {
        let left = self.binary(0)?;
        let mut rest = Vec::new();
        loop {
            let op: &'static str = match self.peek() {
                Tok::Op(o) if matches!(*o, "<" | ">" | "<=" | ">=" | "==" | "!=") => o,
                Tok::Name(n) if n == "in" => "in",
                Tok::Name(n) if n == "is" => "is",
                Tok::Name(n) if n == "not" => "not in",
                _ => break,
            };
            self.next();
            let op = match op {
                "not in" => {
                    if !self.eat_word("in") {
                        return Err(syntax("expected 'in' after 'not'"));
                    }
                    "not in"
                }
                "is" => {
                    if self.eat_word("not") {
                        "is not"
                    } else {
                        "is"
                    }
                }
                other => other,
            };
            rest.push((op, self.binary(0)?));
        }
        if rest.is_empty() {
            Ok(left)
        } else {
            Ok(Node::Compare(Box::new(left), rest))
        }
    }

    fn binary(&mut self, level: usize) -> Result<Node> {
        const LEVELS: &[&[&str]] = &[&["|"], &["^"], &["&"], &["<<", ">>"], &["+", "-"], &["*", "/", "//", "%", "@"]];
        if level == LEVELS.len() {
            return self.unary();
        }
        let mut left = self.binary(level + 1)?;
        loop {
            let op = match self.peek() {
                Tok::Op(o) if LEVELS[level].contains(o) => *o,
                _ => break,
            };
            self.next();
            let right = self.binary(level + 1)?;
            left = Node::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Node> {
        for op in ["-", "+", "~"] {
            if self.eat_op(op) {
                return Ok(Node::Unary(op, Box::new(self.unary()?)));
            }
        }
        self.power()
    }

    fn power(&mut self) -> Result<Node> {
        let base = self.postfix()?;
        if self.eat_op("**") {
            let exponent = self.unary()?;
            return Ok(Node::Binary("**", Box::new(base), Box::new(exponent)));
        }
        Ok(base)
    }

    fn postfix(&mut self) -> Result<Node> {
        let mut node = self.atom()?;
        loop {
            if self.eat_op("(") {
                let mut args = Vec::new();
                let mut kwargs = Vec::new();
                while !self.is_op(")") {
                    if let (Tok::Name(name), Some(Tok::Op("="))) = (self.peek().clone(), self.tokens.get(self.pos + 1)) {
                        self.next();
                        self.next();
                        kwargs.push((name, self.expression()?));
                        if !self.eat_op(",") {
                            break;
                        }
                        continue;
                    }
                    args.push(self.expression()?);
                    if !self.eat_op(",") {
                        break;
                    }
                }
                self.expect_op(")")?;
                node = Node::Call(Box::new(node), args, kwargs);
            } else if self.eat_op("[") {
                let index = self.subscript()?;
                self.expect_op("]")?;
                node = Node::Subscript(Box::new(node), Box::new(index));
            } else if self.is_op(".") {
                self.next();
                match self.next() {
                    Tok::Name(name) => node = Node::Attribute(Box::new(node), name),
                    _ => return Err(syntax("expected an attribute name")),
                }
            } else {
                return Ok(node);
            }
        }
    }

    fn subscript(&mut self) -> Result<Node> {
        let mut parts: Vec<Option<Box<Node>>> = Vec::new();
        let mut is_slice = false;
        let mut current: Option<Box<Node>> = None;
        loop {
            if self.is_op(":") {
                self.next();
                is_slice = true;
                parts.push(current.take());
                continue;
            }
            if self.is_op("]") {
                parts.push(current.take());
                break;
            }
            if current.is_some() {
                return Err(syntax("unexpected token in subscript"));
            }
            current = Some(Box::new(self.expression()?));
        }
        if !is_slice {
            return parts.pop().flatten().map(|b| *b).ok_or_else(|| syntax("empty subscript"));
        }
        if parts.len() > 3 {
            return Err(syntax("too many slice components"));
        }
        parts.resize(3, None);
        let step = parts.pop().unwrap();
        let stop = parts.pop().unwrap();
        let start = parts.pop().unwrap();
        Ok(Node::Slice(start, stop, step))
    }

    fn sequence(&mut self, close: &str) -> Result<(Vec<Node>, bool)> {
        let mut items = Vec::new();
        let mut trailing = false;
        while !self.is_op(close) {
            items.push(self.expression()?);
            trailing = self.eat_op(",");
            if !trailing {
                break;
            }
        }
        self.expect_op(close)?;
        Ok((items, trailing))
    }

    fn atom(&mut self) -> Result<Node> {
        match self.next() {
            Tok::Int(v) => Ok(Node::Const(Value::Int(v))),
            Tok::Float(v) => Ok(Node::Const(Value::Float(v))),
            Tok::Str(mut s) => {
                while let Tok::Str(more) = self.peek().clone() {
                    self.next();
                    s.push_str(&more);
                }
                Ok(Node::Const(Value::Str(s)))
            }
            Tok::Bytes(mut b) => {
                while let Tok::Bytes(more) = self.peek().clone() {
                    self.next();
                    b.extend(more);
                }
                Ok(Node::Const(Value::Bytes(b)))
            }
            Tok::Name(name) => match name.as_str() {
                "None" => Ok(Node::Const(Value::None)),
                "True" => Ok(Node::Const(Value::Bool(true))),
                "False" => Ok(Node::Const(Value::Bool(false))),
                word if KEYWORDS.contains(&word) => Err(syntax(format!("unexpected keyword '{}'", word))),
                _ => Ok(Node::Name(name)),
            },
            Tok::Op("(") => {
                let (mut items, trailing) = self.sequence(")")?;
                if items.len() == 1 && !trailing {
                    Ok(items.pop().unwrap())
                } else {
                    Ok(Node::Tuple(items))
                }
            }
            Tok::Op("[") => Ok(Node::List(self.sequence("]")?.0)),
            Tok::Op("{") => {
                let mut items = Vec::new();
                while !self.is_op("}") {
                    let key = self.expression()?;
                    self.expect_op(":")?;
                    items.push((key, self.expression()?));
                    if !self.eat_op(",") {
                        break;
                    }
                }
                self.expect_op("}")?;
                Ok(Node::Dict(items))
            }
            Tok::Op("...") => Ok(Node::Const(Value::Ellipsis)),
            Tok::End => Err(syntax("unexpected end of expression")),
            other => Err(syntax(format!("unexpected token {:?}", other))),
        }
    }
}

/// The names of Python builtins; like the reference implementation, these never count as
/// variables of an expression.
pub const BUILTINS: &[&str] = &[
    "abs", "all", "any", "ascii", "bin", "bool", "breakpoint", "bytearray", "bytes", "callable", "chr",
    "classmethod", "compile", "complex", "copyright", "credits", "delattr", "dict", "dir", "divmod",
    "enumerate", "eval", "exec", "exit", "filter", "float", "format", "frozenset", "getattr", "globals",
    "hasattr", "hash", "help", "hex", "id", "input", "int", "isinstance", "issubclass", "iter", "len",
    "license", "list", "locals", "map", "max", "memoryview", "min", "next", "object", "oct", "open", "ord",
    "pow", "print", "property", "quit", "range", "repr", "reversed", "round", "set", "setattr", "slice",
    "sorted", "staticmethod", "str", "sum", "super", "tuple", "type", "vars", "zip", "aiter", "anext",
];

#[derive(Clone, Debug)]
pub struct Expression {
    pub source: String,
    root: Node,
}

impl Expression {
    pub fn parse(source: &str) -> Result<Expression> {
        let source = source.trim();
        let mut parser = Parser { tokens: tokenize(source)?, pos: 0 };
        let mut root = parser.expression()?;
        if parser.is_op(",") {
            let mut items = vec![root];
            while parser.eat_op(",") {
                if matches!(parser.peek(), Tok::End) {
                    break;
                }
                items.push(parser.expression()?);
            }
            root = Node::Tuple(items);
        }
        if !matches!(parser.peek(), Tok::End) {
            return Err(syntax(format!("unexpected trailing input in {:?}", source)));
        }
        Ok(Expression { source: source.to_string(), root })
    }

    /// The expression as refinery arguments read it: string literals are byte strings, and the
    /// matrix product operator is exclusive or.
    pub fn refined(mut self) -> Expression {
        refine(&mut self.root);
        self
    }

    /// The free variable names of the expression, without the names of builtins.
    pub fn variables(&self) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        collect(&self.root, &mut names);
        names.retain(|n| !BUILTINS.contains(&n.as_str()));
        names
    }

    pub fn eval(&self, lookup: &dyn Fn(&str) -> Option<Value>) -> Result<Value> {
        eval(&self.root, &Env { lookup, call: None, reduce: None })
    }

    /// Evaluates the expression in an environment that can provide functions and reduce the
    /// result of each arithmetic operation, as `PythonExpression` does when it is given a mask
    /// or a modulus.
    pub fn eval_in(&self, env: &Env) -> Result<Value> {
        eval(&self.root, env)
    }

    pub fn eval_const(&self) -> Result<Value> {
        self.eval(&|_| None)
    }
}

fn refine(node: &mut Node) {
    match node {
        Node::Const(v) => {
            if let Value::Str(s) = v {
                *v = Value::Bytes(std::mem::take(s).into_bytes());
            }
        }
        Node::Name(_) => {}
        Node::Unary(_, a) | Node::Attribute(a, _) => refine(a),
        Node::Binary(op, a, b) => {
            if *op == "@" {
                *op = "^";
            }
            refine(a);
            refine(b);
        }
        Node::BoolOp(_, items) | Node::List(items) | Node::Tuple(items) => items.iter_mut().for_each(refine),
        Node::Compare(a, rest) => {
            refine(a);
            rest.iter_mut().for_each(|(_, n)| refine(n));
        }
        Node::IfElse(a, b, c) => {
            refine(a);
            refine(b);
            refine(c);
        }
        Node::Call(f, args, kwargs) => {
            refine(f);
            args.iter_mut().for_each(refine);
            kwargs.iter_mut().for_each(|(_, n)| refine(n));
        }
        Node::Subscript(a, b) => {
            refine(a);
            refine(b);
        }
        Node::Slice(a, b, c) => {
            for part in [a, b, c].into_iter().flatten() {
                refine(part);
            }
        }
        Node::Dict(items) => items.iter_mut().for_each(|(k, v)| {
            refine(k);
            refine(v);
        }),
    }
}

fn collect(node: &Node, names: &mut BTreeSet<String>) {
    match node {
        Node::Const(_) => {}
        Node::Name(n) => {
            names.insert(n.clone());
        }
        Node::Unary(_, a) => collect(a, names),
        Node::Binary(_, a, b) => {
            collect(a, names);
            collect(b, names);
        }
        Node::BoolOp(_, items) | Node::List(items) | Node::Tuple(items) => {
            items.iter().for_each(|i| collect(i, names))
        }
        Node::Compare(a, rest) => {
            collect(a, names);
            rest.iter().for_each(|(_, n)| collect(n, names));
        }
        Node::IfElse(a, b, c) => {
            collect(a, names);
            collect(b, names);
            collect(c, names);
        }
        Node::Call(f, args, kwargs) => {
            collect(f, names);
            args.iter().for_each(|i| collect(i, names));
            kwargs.iter().for_each(|(_, i)| collect(i, names));
        }
        Node::Subscript(a, b) => {
            collect(a, names);
            collect(b, names);
        }
        Node::Slice(a, b, c) => {
            for part in [a, b, c].into_iter().flatten() {
                collect(part, names);
            }
        }
        Node::Attribute(a, _) => collect(a, names),
        Node::Dict(items) => items.iter().for_each(|(k, v)| {
            collect(k, names);
            collect(v, names);
        }),
    }
}

/// How the result of each arithmetic operation is brought back into a range of integers.
#[derive(Clone, Debug)]
pub enum Reduce {
    Mask(BigInt),
    Modulus(BigInt),
}

/// What an expression is evaluated against: the variables, functions that the caller provides
/// in addition to the builtins, and an optional reduction of arithmetic results.
pub struct Env<'a> {
    pub lookup: &'a dyn Fn(&str) -> Option<Value>,
    pub call: Option<&'a dyn Fn(&str, &[Value]) -> Option<Result<Value>>>,
    pub reduce: Option<&'a Reduce>,
}

impl Env<'_> {
    fn reduced(&self, value: Value) -> Result<Value> {
        match self.reduce {
            None => Ok(value),
            Some(Reduce::Mask(mask)) => value::bitand(&value, &Value::Int(mask.clone())),
            Some(Reduce::Modulus(modulus)) => value::modulo(&value, &Value::Int(modulus.clone())),
        }
    }
}

fn eval(node: &Node, env: &Env) -> Result<Value> {
    match node {
        Node::Const(v) => Ok(v.clone()),
        Node::Name(name) => (env.lookup)(name).ok_or_else(|| Error::VariableMissing(name.clone())),
        Node::Unary(op, a) => {
            let a = eval(a, env)?;
            let result = match *op {
                "-" => value::negate(&a),
                "+" => {
                    if a.is_number() {
                        Ok(match a {
                            Value::Bool(b) => Value::int(b as u8),
                            other => other,
                        })
                    } else {
                        Err(Error::Type(format!("bad operand type for unary +: '{}'", a.type_name())))
                    }
                }
                "~" => value::invert(&a),
                _ => return Ok(Value::Bool(!a.truthy())),
            }?;
            env.reduced(result)
        }
        Node::Binary(op, a, b) => {
            let a = eval(a, env)?;
            let b = eval(b, env)?;
            let result = binary(op, &a, &b)?;
            if matches!(*op, "+" | "*" | "-" | "<<" | "**") {
                return env.reduced(result);
            }
            Ok(result)
        }
        Node::BoolOp(is_and, items) => {
            let mut last = Value::None;
            for item in items {
                last = eval(item, env)?;
                if last.truthy() != *is_and {
                    return Ok(last);
                }
            }
            Ok(last)
        }
        Node::Compare(first, rest) => {
            let mut left = eval(first, env)?;
            for (op, node) in rest {
                let right = eval(node, env)?;
                if !compare(op, &left, &right)? {
                    return Ok(Value::Bool(false));
                }
                left = right;
            }
            Ok(Value::Bool(true))
        }
        Node::IfElse(test, body, orelse) => {
            if eval(test, env)?.truthy() {
                eval(body, env)
            } else {
                eval(orelse, env)
            }
        }
        Node::List(items) => Ok(Value::List(items.iter().map(|i| eval(i, env)).collect::<Result<_>>()?)),
        Node::Tuple(items) => Ok(Value::Tuple(items.iter().map(|i| eval(i, env)).collect::<Result<_>>()?)),
        Node::Dict(items) => {
            let mut out: Vec<(Value, Value)> = Vec::new();
            for (k, v) in items {
                let k = eval(k, env)?;
                let v = eval(v, env)?;
                match out.iter_mut().find(|(e, _)| value::equals(e, &k)) {
                    Some(slot) => slot.1 = v,
                    None => out.push((k, v)),
                }
            }
            Ok(Value::Dict(out))
        }
        Node::Slice(a, b, c) => {
            let part = |n: &Option<Box<Node>>| match n {
                Some(n) => eval(n, env),
                None => Ok(Value::None),
            };
            Ok(Value::Slice(Box::new((part(a)?, part(b)?, part(c)?))))
        }
        Node::Subscript(a, index) => {
            let a = eval(a, env)?;
            let index = eval(index, env)?;
            value::subscript(&a, &index)
        }
        Node::Attribute(_, name) => Err(Error::Type(format!("attribute access to '{}' is not supported", name))),
        Node::Call(function, args, kwargs) => {
            let args: Vec<Value> = args.iter().map(|a| eval(a, env)).collect::<Result<_>>()?;
            let kwargs: Vec<(String, Value)> =
                kwargs.iter().map(|(k, v)| Ok((k.clone(), eval(v, env)?))).collect::<Result<_>>()?;
            match &**function {
                Node::Name(name) => {
                    if let Some(call) = env.call {
                        if let Some(result) = call(name, &args) {
                            return result;
                        }
                    }
                    if !BUILTINS.contains(&name.as_str()) {
                        return Err(match (env.lookup)(name) {
                            Some(v) => Error::Type(format!("'{}' object is not callable", v.type_name())),
                            None => Error::VariableMissing(name.clone()),
                        });
                    }
                    call_builtin(name, &args, &kwargs)
                }
                Node::Attribute(object, method) => {
                    if let Node::Name(type_name) = &**object {
                        if (env.lookup)(type_name).is_none() && BUILTINS.contains(&type_name.as_str()) {
                            return call_static(type_name, method, &args, &kwargs);
                        }
                    }
                    let object = eval(object, env)?;
                    call_method(&object, method, &args, &kwargs)
                }
                _ => Err(Error::Type("object is not callable".into())),
            }
        }
    }
}

pub fn binary(op: &str, a: &Value, b: &Value) -> Result<Value> {
    match op {
        "+" => value::add(a, b),
        "-" => value::sub(a, b),
        "*" => value::mul(a, b),
        "/" => value::truediv(a, b),
        "//" => value::floordiv(a, b),
        "%" => value::modulo(a, b),
        "**" => value::power(a, b),
        "<<" => value::lshift(a, b),
        ">>" => value::rshift(a, b),
        "&" => value::bitand(a, b),
        "|" => value::bitor(a, b),
        "^" => value::bitxor(a, b),
        _ => Err(Error::Type(format!("unsupported operator {}", op))),
    }
}

fn compare(op: &str, a: &Value, b: &Value) -> Result<bool> {
    use std::cmp::Ordering::*;
    Ok(match op {
        "==" => value::equals(a, b),
        "!=" => !value::equals(a, b),
        "in" => value::contains(b, a)?,
        "not in" => !value::contains(b, a)?,
        "is" => matches!((a, b), (Value::None, Value::None)) || (same_type(a, b) && value::equals(a, b)),
        "is not" => !(matches!((a, b), (Value::None, Value::None)) || (same_type(a, b) && value::equals(a, b))),
        "<" => value::compare(a, b)? == Some(Less),
        ">" => value::compare(a, b)? == Some(Greater),
        "<=" => matches!(value::compare(a, b)?, Some(Less | Equal)),
        ">=" => matches!(value::compare(a, b)?, Some(Greater | Equal)),
        _ => return Err(Error::Type(format!("unsupported comparison {}", op))),
    })
}

fn same_type(a: &Value, b: &Value) -> bool {
    std::mem::discriminant(a) == std::mem::discriminant(b)
}

fn arity(name: &str, args: &[Value], min: usize, max: usize) -> Result<()> {
    if args.len() < min || args.len() > max {
        return Err(Error::Type(format!("{}() takes between {} and {} arguments, {} given", name, min, max, args.len())));
    }
    Ok(())
}

fn need_int(name: &str, v: &Value) -> Result<BigInt> {
    v.as_int().ok_or_else(|| Error::Type(format!("{}() requires an integer, not '{}'", name, v.type_name())))
}

fn radix_string(v: &BigInt, radix: u32, prefix: &str) -> String {
    let digits = v.abs().to_str_radix(radix);
    format!("{}{}{}", if v.is_negative() { "-" } else { "" }, prefix, digits)
}

/// Python `int(text, base)`.
pub fn parse_int(text: &str, base: u32) -> Result<BigInt> {
    let bad = || Error::Value(format!("invalid literal for int() with base {}: {}", base, value::str_repr(text)));
    let t = text.trim();
    let (negative, t) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let lower = t.to_ascii_lowercase();
    let (radix, digits) = match base {
        0 => {
            if let Some(r) = lower.strip_prefix("0x") {
                (16, r.to_string())
            } else if let Some(r) = lower.strip_prefix("0o") {
                (8, r.to_string())
            } else if let Some(r) = lower.strip_prefix("0b") {
                (2, r.to_string())
            } else {
                if lower.len() > 1 && lower.starts_with('0') && lower.chars().any(|c| c != '0' && c != '_') {
                    return Err(bad());
                }
                (10, lower)
            }
        }
        16 => (16, lower.strip_prefix("0x").unwrap_or(&lower).to_string()),
        8 => (8, lower.strip_prefix("0o").unwrap_or(&lower).to_string()),
        2 => (2, lower.strip_prefix("0b").unwrap_or(&lower).to_string()),
        b if (2..=36).contains(&b) => (b, lower),
        _ => return Err(Error::Value("int() base must be >= 2 and <= 36, or 0".into())),
    };
    // A single underscore may follow a base prefix (`0x_ff`), but not start a plain number.
    let prefixed = digits.len() != t.len();
    let digits = match digits.strip_prefix('_') {
        Some(rest) if prefixed => rest.to_string(),
        _ => digits,
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
        || digits.starts_with(['+', '-'])
    {
        return Err(bad());
    }
    let digits: String = digits.chars().filter(|c| *c != '_').collect();
    let v = BigInt::from_str_radix(&digits, radix).map_err(|_| bad())?;
    Ok(if negative { -v } else { v })
}

fn to_text(v: &Value) -> Option<String> {
    match v {
        Value::Str(s) => Some(s.clone()),
        Value::Bytes(b) => String::from_utf8(b.clone()).ok(),
        _ => None,
    }
}

fn extreme(name: &str, args: &[Value], want_max: bool) -> Result<Value> {
    let items = if args.len() == 1 { value::iterate(&args[0])? } else { args.to_vec() };
    let mut best: Option<Value> = None;
    for item in items {
        best = Some(match best {
            None => item,
            Some(b) => {
                let ordering = value::compare(&item, &b)?;
                let better = if want_max {
                    ordering == Some(std::cmp::Ordering::Greater)
                } else {
                    ordering == Some(std::cmp::Ordering::Less)
                };
                if better {
                    item
                } else {
                    b
                }
            }
        });
    }
    best.ok_or_else(|| Error::Value(format!("{}() arg is an empty sequence", name)))
}

fn round_half_even(f: f64) -> f64 {
    let r = f.round();
    if (f - f.trunc()).abs() == 0.5 && r % 2.0 != 0.0 {
        r - f.signum()
    } else {
        r
    }
}

fn float_to_int(name: &str, f: f64) -> Result<Value> {
    if f.is_nan() {
        return Err(Error::Value(format!("cannot convert float NaN to integer in {}()", name)));
    }
    if f.is_infinite() {
        return Err(Error::Overflow(format!("cannot convert float infinity to integer in {}()", name)));
    }
    Ok(Value::Int(num_traits::FromPrimitive::from_f64(f.trunc()).unwrap()))
}

pub fn call_builtin(name: &str, args: &[Value], kwargs: &[(String, Value)]) -> Result<Value> {
    let kw = |key: &str| kwargs.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    match name {
        "len" => {
            arity(name, args, 1, 1)?;
            Ok(Value::int(value::length(&args[0])?))
        }
        "abs" => {
            arity(name, args, 1, 1)?;
            match &args[0] {
                Value::Float(f) => Ok(Value::Float(f.abs())),
                v => Ok(Value::Int(need_int(name, v)?.abs())),
            }
        }
        "int" => {
            arity(name, args, 0, 2)?;
            if args.is_empty() {
                return Ok(Value::int(0));
            }
            if args.len() == 2 || kw("base").is_some() {
                let base = need_int(name, args.get(1).or(kw("base")).unwrap())?;
                let text = to_text(&args[0]).ok_or_else(|| Error::Type("int() can't convert non-string with explicit base".into()))?;
                return Ok(Value::Int(parse_int(&text, base.to_u32().unwrap_or(99))?));
            }
            match &args[0] {
                Value::Float(f) => float_to_int(name, *f),
                Value::Str(_) | Value::Bytes(_) => {
                    let text = to_text(&args[0]).ok_or_else(|| Error::Value("invalid literal for int()".into()))?;
                    Ok(Value::Int(parse_int(&text, 10)?))
                }
                v => Ok(Value::Int(need_int(name, v)?)),
            }
        }
        "float" => {
            arity(name, args, 0, 1)?;
            match args.first() {
                None => Ok(Value::Float(0.0)),
                Some(text @ (Value::Str(_) | Value::Bytes(_))) => {
                    let s = to_text(text).ok_or_else(|| Error::Value("could not convert string to float".into()))?;
                    s.trim()
                        .replace('_', "")
                        .parse::<f64>()
                        .map(Value::Float)
                        .map_err(|_| Error::Value(format!("could not convert string to float: {}", value::str_repr(&s))))
                }
                Some(v) => v
                    .as_f64()
                    .map(Value::Float)
                    .ok_or_else(|| Error::Type("float() argument must be a string or a real number".into())),
            }
        }
        "bool" => {
            arity(name, args, 0, 1)?;
            Ok(Value::Bool(args.first().map_or(false, Value::truthy)))
        }
        "str" => {
            arity(name, args, 0, 3)?;
            match args {
                [] => Ok(Value::Str(String::new())),
                [v] => Ok(Value::Str(v.to_py_str())),
                [Value::Bytes(b), ..] => Ok(Value::Str(
                    String::from_utf8(b.clone()).map_err(|_| Error::Value("invalid utf-8 in str()".into()))?,
                )),
                _ => Err(Error::Type("decoding str is not supported".into())),
            }
        }
        "repr" => {
            arity(name, args, 1, 1)?;
            Ok(Value::Str(args[0].repr()))
        }
        "bytes" | "bytearray" => {
            arity(name, args, 0, 3)?;
            match args {
                [] => Ok(Value::Bytes(Vec::new())),
                [Value::Bytes(b)] => Ok(Value::Bytes(b.clone())),
                [Value::Str(s), ..] if args.len() >= 2 => Ok(Value::Bytes(s.as_bytes().to_vec())),
                [Value::Str(_)] => Err(Error::Type("string argument without an encoding".into())),
                [v] if v.as_int().is_some() => {
                    let n = v.as_usize().filter(|n| *n <= 0x4000_0000).ok_or_else(|| Error::Value("negative count".into()))?;
                    Ok(Value::Bytes(vec![0; n]))
                }
                [v] => {
                    let mut out = Vec::new();
                    for item in value::iterate(v)? {
                        let b = item.as_int().and_then(|i| i.to_u8()).ok_or_else(|| Error::Value("bytes must be in range(0, 256)".into()))?;
                        out.push(b);
                    }
                    Ok(Value::Bytes(out))
                }
                _ => Err(Error::Type("unsupported arguments for bytes()".into())),
            }
        }
        "hex" => {
            arity(name, args, 1, 1)?;
            Ok(Value::Str(radix_string(&need_int(name, &args[0])?, 16, "0x")))
        }
        "bin" => {
            arity(name, args, 1, 1)?;
            Ok(Value::Str(radix_string(&need_int(name, &args[0])?, 2, "0b")))
        }
        "oct" => {
            arity(name, args, 1, 1)?;
            Ok(Value::Str(radix_string(&need_int(name, &args[0])?, 8, "0o")))
        }
        "ord" => {
            arity(name, args, 1, 1)?;
            match &args[0] {
                Value::Str(s) if s.chars().count() == 1 => Ok(Value::int(s.chars().next().unwrap() as u32)),
                Value::Bytes(b) if b.len() == 1 => Ok(Value::int(b[0])),
                _ => Err(Error::Type("ord() expected a character".into())),
            }
        }
        "chr" => {
            arity(name, args, 1, 1)?;
            let code = need_int(name, &args[0])?;
            code.to_u32()
                .and_then(char::from_u32)
                .map(|c| Value::Str(c.to_string()))
                .ok_or_else(|| Error::Value("chr() arg not in range(0x110000)".into()))
        }
        "min" => extreme(name, args, false),
        "max" => extreme(name, args, true),
        "sum" => {
            arity(name, args, 1, 2)?;
            let mut total = args.get(1).cloned().unwrap_or_else(|| Value::int(0));
            for item in value::iterate(&args[0])? {
                total = value::add(&total, &item)?;
            }
            Ok(total)
        }
        "any" => {
            arity(name, args, 1, 1)?;
            Ok(Value::Bool(value::iterate(&args[0])?.iter().any(Value::truthy)))
        }
        "all" => {
            arity(name, args, 1, 1)?;
            Ok(Value::Bool(value::iterate(&args[0])?.iter().all(Value::truthy)))
        }
        "pow" => {
            arity(name, args, 2, 3)?;
            if args.len() == 3 {
                let (b, e, m) = (need_int(name, &args[0])?, need_int(name, &args[1])?, need_int(name, &args[2])?);
                if m.is_zero() {
                    return Err(Error::Value("pow() 3rd argument cannot be 0".into()));
                }
                // CPython `long_pow`: a modulus of absolute value one gives zero before the base is
                // inverted; a negative exponent raises the inverse of the base to its negation.
                let modulus = m.abs();
                if modulus.is_one() {
                    return Ok(Value::int(0));
                }
                let (b, e) = if e.is_negative() {
                    match b.modinv(&modulus) {
                        Some(inverse) => (inverse, -e),
                        None => return Err(Error::Value("base is not invertible for the given modulus".into())),
                    }
                } else {
                    (b, e)
                };
                let r = b.modpow(&e, &modulus);
                return Ok(Value::Int(if m.is_negative() && !r.is_zero() { r + m } else { r }));
            }
            value::power(&args[0], &args[1])
        }
        "divmod" => {
            arity(name, args, 2, 2)?;
            Ok(Value::Tuple(vec![value::floordiv(&args[0], &args[1])?, value::modulo(&args[0], &args[1])?]))
        }
        "round" => {
            arity(name, args, 1, 2)?;
            match (&args[0], args.get(1)) {
                (Value::Float(f), None) | (Value::Float(f), Some(Value::None)) => float_to_int(name, round_half_even(*f)),
                (Value::Float(f), Some(n)) => {
                    let digits = need_int(name, n)?.to_i32().unwrap_or(0);
                    if !f.is_finite() {
                        return Ok(Value::Float(*f));
                    }
                    if digits >= 0 {
                        // Formatting rounds the exact binary value correctly, as CPython does.
                        let text = format!("{:.*}", digits.min(330) as usize, f);
                        Ok(Value::Float(text.parse::<f64>().unwrap_or(*f)))
                    } else {
                        let scale = 10f64.powi(-digits);
                        Ok(Value::Float(round_half_even(f / scale) * scale))
                    }
                }
                (v, _) => Ok(Value::Int(need_int(name, v)?)),
            }
        }
        "range" => {
            arity(name, args, 1, 3)?;
            let ints: Vec<BigInt> = args.iter().map(|a| need_int(name, a)).collect::<Result<_>>()?;
            let (start, stop, step) = match ints.len() {
                1 => (BigInt::zero(), ints[0].clone(), BigInt::from(1)),
                2 => (ints[0].clone(), ints[1].clone(), BigInt::from(1)),
                _ => (ints[0].clone(), ints[1].clone(), ints[2].clone()),
            };
            if step.is_zero() {
                return Err(Error::Value("range() arg 3 must not be zero".into()));
            }
            let mut out = Vec::new();
            let mut k = start;
            while (step.is_positive() && k < stop) || (step.is_negative() && k > stop) {
                if out.len() > 0x100_0000 {
                    return Err(Error::Value("range is too large".into()));
                }
                out.push(Value::Int(k.clone()));
                k += &step;
            }
            Ok(Value::List(out))
        }
        "list" | "tuple" | "sorted" | "reversed" | "set" | "frozenset" => {
            arity(name, args, 0, 1)?;
            let mut items = match args.first() {
                Some(v) => value::iterate(v)?,
                None => Vec::new(),
            };
            match name {
                "sorted" => {
                    let mut failure = None;
                    items.sort_by(|a, b| match value::compare(a, b) {
                        Ok(Some(o)) => o,
                        Ok(None) => std::cmp::Ordering::Equal,
                        Err(e) => {
                            failure = Some(e);
                            std::cmp::Ordering::Equal
                        }
                    });
                    if let Some(e) = failure {
                        return Err(e);
                    }
                    if kw("reverse").map_or(false, Value::truthy) {
                        items.reverse();
                    }
                }
                "reversed" => items.reverse(),
                "set" | "frozenset" => {
                    let mut unique: Vec<Value> = Vec::new();
                    for item in items {
                        if !unique.iter().any(|u| value::equals(u, &item)) {
                            unique.push(item);
                        }
                    }
                    items = unique;
                }
                _ => {}
            }
            Ok(if name == "tuple" { Value::Tuple(items) } else { Value::List(items) })
        }
        "slice" => {
            arity(name, args, 1, 3)?;
            let none = Value::None;
            let (a, b, c) = match args.len() {
                1 => (&none, &args[0], &none),
                2 => (&args[0], &args[1], &none),
                _ => (&args[0], &args[1], &args[2]),
            };
            Ok(Value::Slice(Box::new((a.clone(), b.clone(), c.clone()))))
        }
        _ => Err(Error::Type(format!("the function {}() is not supported in expressions", name))),
    }
}

fn call_static(type_name: &str, method: &str, args: &[Value], kwargs: &[(String, Value)]) -> Result<Value> {
    match (type_name, method) {
        ("int", "from_bytes") => {
            let data = match args.first() {
                Some(Value::Bytes(b)) => b.clone(),
                Some(other) => value::iterate(other)?
                    .iter()
                    .map(|v| v.as_int().and_then(|i| i.to_u8()).ok_or_else(|| Error::Value("bytes must be in range(0, 256)".into())))
                    .collect::<Result<Vec<u8>>>()?,
                None => return Err(Error::Type("from_bytes() missing argument".into())),
            };
            let order = args.get(1).or(kwargs.iter().find(|(k, _)| k == "byteorder").map(|(_, v)| v));
            let big = match order {
                None => true,
                Some(Value::Str(s)) if s == "big" => true,
                Some(Value::Str(s)) if s == "little" => false,
                _ => return Err(Error::Value("byteorder must be either 'little' or 'big'".into())),
            };
            let signed = kwargs.iter().find(|(k, _)| k == "signed").map_or(false, |(_, v)| v.truthy());
            let mut v = value::int_from_bytes(&data, big);
            if signed && !data.is_empty() {
                let top = if big { data[0] } else { data[data.len() - 1] };
                if top & 0x80 != 0 {
                    v -= BigInt::from(1) << (8 * data.len());
                }
            }
            Ok(Value::Int(v))
        }
        ("bytes", "fromhex") | ("bytearray", "fromhex") => match args.first() {
            Some(Value::Str(s)) => {
                let digits: Vec<char> = s.chars().filter(|c| !c.is_whitespace()).collect();
                if digits.len() % 2 != 0 {
                    return Err(Error::Value("non-hexadecimal number found in fromhex() arg".into()));
                }
                digits
                    .chunks(2)
                    .map(|pair| {
                        let text: String = pair.iter().collect();
                        u8::from_str_radix(&text, 16).map_err(|_| Error::Value("non-hexadecimal number found in fromhex() arg".into()))
                    })
                    .collect::<Result<Vec<u8>>>()
                    .map(Value::Bytes)
            }
            _ => Err(Error::Type("fromhex() argument must be str".into())),
        },
        _ => Err(Error::Type(format!("{}.{}() is not supported in expressions", type_name, method))),
    }
}

fn call_method(object: &Value, method: &str, args: &[Value], kwargs: &[(String, Value)]) -> Result<Value> {
    let kw = |key: &str| kwargs.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    match (object, method) {
        (v, "bit_length") if v.as_int().is_some() => Ok(Value::int(v.as_int().unwrap().bits())),
        (v, "bit_count") if v.as_int().is_some() => {
            let (_, digits) = v.as_int().unwrap().to_u32_digits();
            Ok(Value::int(digits.iter().map(|d| d.count_ones() as u64).sum::<u64>()))
        }
        (v, "to_bytes") if v.as_int().is_some() => {
            let size = args.first().or(kw("length")).map(|v| need_int(method, v)).transpose()?.and_then(|n| n.to_usize()).unwrap_or(1);
            let big = match args.get(1).or(kw("byteorder")) {
                None => true,
                Some(Value::Str(s)) if s == "big" => true,
                Some(Value::Str(s)) if s == "little" => false,
                _ => return Err(Error::Value("byteorder must be either 'little' or 'big'".into())),
            };
            let signed = kw("signed").map_or(false, Value::truthy);
            Ok(Value::Bytes(value::int_to_bytes(&v.as_int().unwrap(), size, big, signed)?))
        }
        (Value::Bytes(b), "hex") => Ok(Value::Str(b.iter().map(|x| format!("{:02x}", x)).collect())),
        (Value::Bytes(b), "decode") => String::from_utf8(b.clone())
            .map(Value::Str)
            .map_err(|_| Error::Value("the byte string is not valid utf-8".into())),
        (Value::Str(s), "encode") => Ok(Value::Bytes(s.as_bytes().to_vec())),
        (Value::Str(s), "upper") => Ok(Value::Str(s.to_uppercase())),
        (Value::Str(s), "lower") => Ok(Value::Str(s.to_lowercase())),
        (Value::Str(s), "strip") if args.is_empty() => Ok(Value::Str(s.trim().to_string())),
        (Value::Bytes(b), "upper") => Ok(Value::Bytes(b.to_ascii_uppercase())),
        (Value::Bytes(b), "lower") => Ok(Value::Bytes(b.to_ascii_lowercase())),
        (Value::Str(s), "startswith") => match args.first() {
            Some(Value::Str(p)) => Ok(Value::Bool(s.starts_with(p.as_str()))),
            _ => Err(Error::Type("startswith() requires a str".into())),
        },
        (Value::Str(s), "endswith") => match args.first() {
            Some(Value::Str(p)) => Ok(Value::Bool(s.ends_with(p.as_str()))),
            _ => Err(Error::Type("endswith() requires a str".into())),
        },
        (Value::Bytes(s), "startswith") => match args.first() {
            Some(Value::Bytes(p)) => Ok(Value::Bool(s.starts_with(p))),
            _ => Err(Error::Type("startswith() requires bytes".into())),
        },
        (Value::Bytes(s), "endswith") => match args.first() {
            Some(Value::Bytes(p)) => Ok(Value::Bool(s.ends_with(p))),
            _ => Err(Error::Type("endswith() requires bytes".into())),
        },
        (Value::Bytes(s), "count") => match args.first() {
            Some(Value::Bytes(p)) if !p.is_empty() => {
                let mut count = 0usize;
                let mut i = 0;
                while i + p.len() <= s.len() {
                    if &s[i..i + p.len()] == &p[..] {
                        count += 1;
                        i += p.len();
                    } else {
                        i += 1;
                    }
                }
                Ok(Value::int(count))
            }
            Some(v) if v.as_int().is_some() => {
                let b = v.as_int().unwrap().to_u8().ok_or_else(|| Error::Value("byte must be in range(0, 256)".into()))?;
                Ok(Value::int(s.iter().filter(|x| **x == b).count()))
            }
            _ => Err(Error::Type("count() requires bytes or an integer".into())),
        },
        (Value::Bytes(s), "find") | (Value::Bytes(s), "index") => match args.first() {
            Some(Value::Bytes(p)) => {
                let found = if p.is_empty() { Some(0) } else { s.windows(p.len()).position(|w| w == &p[..]) };
                match found {
                    Some(k) => Ok(Value::int(k)),
                    None if method == "find" => Ok(Value::int(-1)),
                    None => Err(Error::Value("subsection not found".into())),
                }
            }
            _ => Err(Error::Type(format!("{}() requires bytes", method))),
        },
        _ => Err(Error::Type(format!(
            "the method {}() of '{}' is not supported in expressions",
            method,
            object.type_name()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(s: &str) -> String {
        Expression::parse(s).and_then(|e| e.eval_const()).map(|v| v.repr()).unwrap_or_else(|e| format!("!{}", e.python_name()))
    }

    #[test]
    fn arithmetic_follows_python() {
        assert_eq!(ev("0x11+4*0x34"), "225");
        assert_eq!(ev("-7 // 2"), "-4");
        assert_eq!(ev("-7 % 3"), "2");
        assert_eq!(ev("7 % -3"), "-2");
        assert_eq!(ev("-2 ** 2"), "-4");
        assert_eq!(ev("2 ** -1"), "0.5");
        assert_eq!(ev("2 ** 3 ** 2"), "512");
        assert_eq!(ev("1 << 100"), "1267650600228229401496703205376");
        assert_eq!(ev("~5"), "-6");
        assert_eq!(ev("7 / 2"), "3.5");
        assert_eq!(ev("6 / 2"), "3.0");
        assert_eq!(ev("1 if 2 > 1 else 3"), "1");
        assert_eq!(ev("1 < 2 < 3"), "True");
        assert_eq!(ev("1 < 2 > 3"), "False");
        assert_eq!(ev("0 or 5"), "5");
        assert_eq!(ev("3 and 0"), "0");
        assert_eq!(ev("not 0"), "True");
        assert_eq!(ev("1_000"), "1000");
        assert_eq!(ev("1 / 0"), "!ZeroDivisionError");
        assert_eq!(ev("True + True"), "2");
        assert_eq!(ev("1e3"), "1000.0");
        assert_eq!(ev("1e16"), "1e+16");
        assert_eq!(ev("0.1 + 0.2"), "0.30000000000000004");
    }

    #[test]
    fn sequences_follow_python() {
        assert_eq!(ev("b'ab' * 2"), "b'abab'");
        assert_eq!(ev("'ab' + 'c'"), "'abc'");
        assert_eq!(ev("b'abc'[1]"), "98");
        assert_eq!(ev("b'abcdef'[1:4]"), "b'bcd'");
        assert_eq!(ev("b'abcdef'[::-1]"), "b'fedcba'");
        assert_eq!(ev("[1, 2, 3][-1]"), "3");
        assert_eq!(ev("len('abc')"), "3");
        assert_eq!(ev("(1,)"), "(1,)");
        assert_eq!(ev("1, 2"), "(1, 2)");
        assert_eq!(ev("max(1, 5, 3)"), "5");
        assert_eq!(ev("sum(range(5))"), "10");
        assert_eq!(ev("int('ff', 16)"), "255");
        assert_eq!(ev("hex(255)"), "'0xff'");
        assert_eq!(ev("int.from_bytes(b'\\x01\\x02', 'little')"), "513");
        assert_eq!(ev("(513).to_bytes(2, 'little')"), "b'\\x01\\x02'");
        assert_eq!(ev("b'\\x00\\xff'"), "b'\\x00\\xff'");
        assert_eq!(ev("3 in [1, 2, 3]"), "True");
        assert_eq!(ev("b'bc' in b'abcd'"), "True");
    }

    #[test]
    fn variables_are_reported_and_looked_up() {
        let e = Expression::parse("len(x) + size * 2").unwrap();
        assert_eq!(e.variables().into_iter().collect::<Vec<_>>(), vec!["size", "x"]);
        let v = e
            .eval(&|n| match n {
                "x" => Some(Value::Bytes(vec![1, 2, 3])),
                "size" => Some(Value::int(10)),
                _ => None,
            })
            .unwrap();
        assert_eq!(v.repr(), "23");
        assert!(matches!(e.eval_const(), Err(Error::VariableMissing(_))));
    }

    #[test]
    fn garbage_is_rejected() {
        assert_eq!(ev("B0fGtH*9/HKlwT:"), "!ParserError");
        assert_eq!(ev("1 +"), "!ParserError");
        assert_eq!(ev("08"), "!ParserError");
        assert_eq!(ev(""), "!ParserError");
    }
}
