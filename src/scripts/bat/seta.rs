//! The arithmetic of `SET /A`.
//!
//! The reference rewrites the expression a little, has Python parse it as a Python expression
//! (`refinery.lib.deobfuscation.cautious_parse`), and evaluates the syntax tree with the 32-bit
//! arithmetic of cmd.exe. This module parses the same subset of Python: integers, names, unary
//! and binary operators. Everything else that Python would parse is refused by the reference
//! with the same diagnostic as a syntax error, so it is a parsing failure here, too.
//!
//! The reference replaces each character that cannot occur in a Python expression by a name
//! fragment, so that such characters become part of variable names; here they are simply
//! accepted as characters of a name.

use std::collections::HashMap;

use super::pystr::{is_space, is_word};

#[derive(Debug)]
pub enum Node {
    Int(i64),
    /// A constant that Python parses but the evaluation refuses: a float or a complex number.
    Unsupported,
    Name(String),
    Unary(char, Box<Node>),
    Binary(&'static str, Box<Node>, Box<Node>),
}

/// How the evaluation of an expression fails.
#[derive(Debug, PartialEq)]
pub enum EvalError {
    ZeroDivision,
    Unsupported,
}

pub fn mask(value: i128) -> i64 {
    let value = value & 0xFFFF_FFFF;
    if value & 0x8000_0000 != 0 {
        (value - 0x1_0000_0000) as i64
    } else {
        value as i64
    }
}

fn div(a: i64, b: i64) -> Result<i64, EvalError> {
    if b == 0 {
        return Err(EvalError::ZeroDivision);
    }
    let q = a.abs() / b.abs();
    Ok(if (a < 0) != (b < 0) { -q } else { q })
}

pub fn eval(node: &Node, namespace: &HashMap<String, i64>) -> Result<i64, EvalError> {
    match node {
        Node::Int(v) => Ok(*v),
        Node::Unsupported => Err(EvalError::Unsupported),
        Node::Name(id) => Ok(mask(*namespace.get(&id.to_uppercase()).unwrap_or(&0) as i128)),
        Node::Unary(op, operand) => {
            let value = eval(operand, namespace)? as i128;
            match op {
                '-' => Ok(mask(-value)),
                '~' => Ok(mask(!value)),
                '+' => Ok(mask(value)),
                _ => Err(EvalError::Unsupported),
            }
        }
        Node::Binary(op, left, right) => {
            let a = eval(left, namespace)?;
            let b = eval(right, namespace)?;
            match *op {
                "/" | "//" => Ok(mask(div(a, b)? as i128)),
                "%" => Ok(mask(a as i128 - div(a, b)? as i128 * b as i128)),
                "<<" | ">>" => {
                    let shift = if b >= 0 { b.min(64) } else { 64 } as u32;
                    let a = a as i128;
                    Ok(mask(if *op == "<<" { a << shift } else { a >> shift }))
                }
                "+" => Ok(mask(a as i128 + b as i128)),
                "-" => Ok(mask(a as i128 - b as i128)),
                "*" => Ok(mask(a as i128 * b as i128)),
                "&" => Ok(mask((a & b) as i128)),
                "|" => Ok(mask((a | b) as i128)),
                "^" => Ok(mask((a ^ b) as i128)),
                _ => Err(EvalError::Unsupported),
            }
        }
    }
}

/// The names that the expression loads, in no particular order.
pub fn names(node: &Node, out: &mut Vec<String>) {
    match node {
        Node::Name(id) => out.push(id.clone()),
        Node::Unary(_, operand) => names(operand, out),
        Node::Binary(_, left, right) => {
            names(left, out);
            names(right, out);
        }
        _ => {}
    }
}

/// `re.sub(r'\b0([0-7]+)\b', r'0o\1', definition)`.
pub fn octal_literals(definition: &str) -> String {
    let chars: Vec<char> = definition.chars().collect();
    let mut out = String::with_capacity(definition.len() + 8);
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '0' && (i == 0 || !is_word(chars[i - 1])) {
            let mut j = i + 1;
            while j < chars.len() && ('0'..='7').contains(&chars[j]) {
                j += 1;
            }
            if j > i + 1 && (j == chars.len() || !is_word(chars[j])) {
                out.push_str("0o");
                out.extend(&chars[i + 1..j]);
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Int(i64),
    Unsupported,
    Name(String),
    Op(&'static str),
}

const KEYWORDS: &[&str] = &[
    "and", "as", "assert", "async", "await", "break", "class", "continue", "def", "del", "elif", "else", "except",
    "finally", "for", "from", "global", "if", "import", "in", "is", "lambda", "nonlocal", "or", "pass", "raise",
    "return", "try", "while", "with", "yield",
];

/// Whether the reference leaves the character as it is; every other character becomes part
/// of a name.
fn is_plain(c: char) -> bool {
    is_word(c) || is_space(c) || "-()!~*/%+><&^|".contains(c)
}

fn is_name_char(c: char) -> bool {
    is_word(c) || !is_plain(c)
}

fn digits(chars: &[char], i: &mut usize, radix: u32) -> Option<(i64, usize)> {
    // digits with single underscores between them; returns the value modulo 2**32
    let mut value: u64 = 0;
    let mut count = 0;
    let mut last_underscore = false;
    while *i < chars.len() {
        let c = chars[*i];
        if c == '_' {
            if last_underscore || *i + 1 >= chars.len() || !chars[*i + 1].is_digit(radix) {
                return None;
            }
            if count == 0 && radix == 10 {
                return None;
            }
            last_underscore = true;
            *i += 1;
            continue;
        }
        let Some(d) = (if c.is_ascii() { c.to_digit(radix) } else { None }) else { break };
        value = (value.wrapping_mul(radix as u64).wrapping_add(d as u64)) & 0xFFFF_FFFF;
        count += 1;
        last_underscore = false;
        *i += 1;
    }
    if count == 0 {
        return None;
    }
    Some((mask(value as i128), count))
}

fn number(chars: &[char], i: &mut usize) -> Option<Tok> {
    let start = *i;
    if chars[*i] == '0' && *i + 1 < chars.len() && "xXoObB".contains(chars[*i + 1]) {
        let radix = match chars[*i + 1] {
            'x' | 'X' => 16,
            'o' | 'O' => 8,
            _ => 2,
        };
        *i += 2;
        if *i < chars.len() && chars[*i] == '_' {
            *i += 1;
        }
        let (value, _) = digits(chars, i, radix)?;
        return Some(Tok::Int(value));
    }
    let (value, count) = digits(chars, i, 10)?;
    let mut float = false;
    if *i < chars.len() && (chars[*i] == 'e' || chars[*i] == 'E') {
        let mut j = *i + 1;
        if j < chars.len() && (chars[j] == '+' || chars[j] == '-') {
            j += 1;
        }
        if j < chars.len() && chars[j].is_ascii_digit() {
            digits(chars, &mut j, 10)?;
            *i = j;
            float = true;
        }
    }
    if *i < chars.len() && (chars[*i] == 'j' || chars[*i] == 'J') {
        *i += 1;
        return Some(Tok::Unsupported);
    }
    if float {
        return Some(Tok::Unsupported);
    }
    let text: String = chars[start..*i].iter().filter(|c| **c != '_').collect();
    if text.len() > 1 && text.starts_with('0') && text.chars().any(|c| c != '0') {
        // leading zeros in decimal integer literals are not permitted
        return None;
    }
    if count > 4300 {
        // Python refuses to convert a decimal literal of more than 4300 digits
        return None;
    }
    Some(Tok::Int(value))
}

fn tokenize(definition: &str) -> Option<Vec<Tok>> {
    let chars: Vec<char> = definition.chars().filter(|c| !is_space(*c)).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_digit() {
            out.push(number(&chars, &mut i)?);
            if i < chars.len() && is_name_char(chars[i]) {
                return None;
            }
            continue;
        }
        if is_name_char(c) {
            if c.is_numeric() {
                return None;
            }
            let start = i;
            while i < chars.len() && is_name_char(chars[i]) {
                i += 1;
            }
            out.push(Tok::Name(chars[start..i].iter().collect()));
            continue;
        }
        let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
        let op = match two.as_str() {
            "<<" => "<<",
            ">>" => ">>",
            "**" => "**",
            "//" => "//",
            _ => match c {
                '-' => "-",
                '(' => "(",
                ')' => ")",
                '~' => "~",
                '*' => "*",
                '/' => "/",
                '%' => "%",
                '+' => "+",
                '&' => "&",
                '^' => "^",
                '|' => "|",
                _ => return None,
            },
        };
        i += op.len();
        out.push(Tok::Op(op));
    }
    Some(out)
}

struct Parser {
    tokens: Vec<Tok>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn peek_op(&self) -> Option<&'static str> {
        match self.tokens.get(self.pos) {
            Some(Tok::Op(op)) => Some(op),
            _ => None,
        }
    }

    fn binary(&mut self, ops: &[&'static str], next: fn(&mut Parser) -> Option<Node>) -> Option<Node> {
        let mut left = next(self)?;
        while let Some(op) = self.peek_op().filter(|op| ops.contains(op)) {
            self.pos += 1;
            let right = next(self)?;
            left = Node::Binary(op, Box::new(left), Box::new(right));
        }
        Some(left)
    }

    fn test(&mut self) -> Option<Node> {
        if self.tokens.get(self.pos) == Some(&Tok::Name("not".into())) {
            self.pos += 1;
            self.depth += 1;
            if self.depth > 150 {
                return None;
            }
            let operand = self.test()?;
            self.depth -= 1;
            return Some(Node::Unary('!', Box::new(operand)));
        }
        self.or()
    }

    fn or(&mut self) -> Option<Node> {
        self.binary(&["|"], Parser::xor)
    }

    fn xor(&mut self) -> Option<Node> {
        self.binary(&["^"], Parser::and)
    }

    fn and(&mut self) -> Option<Node> {
        self.binary(&["&"], Parser::shift)
    }

    fn shift(&mut self) -> Option<Node> {
        self.binary(&["<<", ">>"], Parser::arith)
    }

    fn arith(&mut self) -> Option<Node> {
        self.binary(&["+", "-"], Parser::term)
    }

    fn term(&mut self) -> Option<Node> {
        self.binary(&["*", "/", "//", "%"], Parser::factor)
    }

    fn factor(&mut self) -> Option<Node> {
        if let Some(op) = self.peek_op().filter(|op| ["+", "-", "~"].contains(op)) {
            self.pos += 1;
            self.depth += 1;
            if self.depth > 150 {
                return None;
            }
            let operand = self.factor()?;
            self.depth -= 1;
            return Some(Node::Unary(op.chars().next()?, Box::new(operand)));
        }
        self.power()
    }

    fn power(&mut self) -> Option<Node> {
        let base = self.atom()?;
        if self.peek_op() == Some("**") {
            self.pos += 1;
            let exponent = self.factor()?;
            return Some(Node::Binary("**", Box::new(base), Box::new(exponent)));
        }
        Some(base)
    }

    fn atom(&mut self) -> Option<Node> {
        let token = self.tokens.get(self.pos)?.clone();
        self.pos += 1;
        match token {
            Tok::Int(v) => Some(Node::Int(v)),
            Tok::Unsupported => Some(Node::Unsupported),
            Tok::Name(name) => match name.as_str() {
                "True" | "False" | "None" => Some(Node::Int(0)),
                "not" => None,
                n if KEYWORDS.contains(&n) => None,
                _ => Some(Node::Name(name)),
            },
            Tok::Op("(") => {
                self.depth += 1;
                if self.depth > 150 {
                    return None;
                }
                let inner = self.test()?;
                self.depth -= 1;
                if self.peek_op() != Some(")") {
                    return None;
                }
                self.pos += 1;
                Some(inner)
            }
            Tok::Op(_) => None,
        }
    }
}

/// Parses an expression; `None` stands for every way in which the reference refuses one.
pub fn parse(definition: &str) -> Option<Node> {
    let tokens = tokenize(definition)?;
    let mut parser = Parser { tokens, pos: 0, depth: 0 };
    let node = parser.test()?;
    if parser.pos != parser.tokens.len() {
        return None;
    }
    Some(node)
}
