//! Port of `refinery/lib/excel/formula/parse.py`: the text parser for Excel formula sources.
//!
//! The precedence chain follows the reference, loosest to tightest: comparisons, concatenation,
//! addition, multiplication, exponentiation, the postfix percent, the unary sign, and the
//! reference operators (intersection, then range). The union is only read inside parentheses.
//! On any input that does not read as one whole formula the result is an
//! [`Xl::UnparsedFormula`] holding the text, never an error.
//!
//! The reference parses under a recursion limit of `TREE_RECURSION_DEPTH` frames and returns the
//! unparsed carrier when a formula nests deeper. Every method below counts the interpreter frames
//! of its counterpart, so that the nesting depth at which a formula turns unparsed is the same.

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use super::model::{add, FormulaKind, Xl, XlBinaryOperator, XlRow, XlUnaryOperator};
use crate::excel::common::{decimal_run, py_int, ref2rc};
use crate::scripts::base::pynum::Num;
use crate::scripts::base::pystr;
use crate::scripts::base::{NodeId, Tree, TREE_RECURSION_DEPTH};

/// The locale-dependent characters of formula text (`International`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct International {
    pub list_separator: String,
    pub left_bracket: String,
    pub right_bracket: String,
}

impl Default for International {
    fn default() -> Self {
        International { list_separator: ",".into(), left_bracket: "[".into(), right_bracket: "]".into() }
    }
}

/// The frames below the call of `parse_formula` in the reference when it is called from a plain
/// function of a script (the vector generator); see [`parse_formula_framed`].
pub const PARSE_BASE_FRAMES: usize = 8;

/// The frames that constructing a node takes in the reference (`__init__`, `__post_init__`,
/// `_compute_children`, `_classify_fields`).
const CTOR: usize = 4;

/// `parse_formula`: parse formula text into the model; anything that does not read as one
/// whole formula becomes an [`Xl::UnparsedFormula`] carrying the text.
pub fn parse_formula<K: FormulaKind>(tree: &mut Tree<K>, text: &str, international: Option<&International>) -> NodeId {
    parse_formula_framed(tree, text, international, PARSE_BASE_FRAMES)
}

/// [`parse_formula`] for a caller that is `used` interpreter frames deep in the reference.
pub fn parse_formula_framed<K: FormulaKind>(
    tree: &mut Tree<K>,
    text: &str,
    international: Option<&International>,
    used: usize,
) -> NodeId {
    let stripped = pystr::strip(text);
    if text.is_empty() || stripped.is_empty() {
        return add(tree, Xl::unparsed(text));
    }
    let default = International::default();
    let international = international.unwrap_or(&default);
    let mut parser = Parser {
        tree,
        src: stripped.chars().collect(),
        pos: 0,
        sep: international.list_separator.clone(),
        lb: international.left_bracket.clone(),
        rb: international.right_bracket.clone(),
        spaced: false,
        // parse_formula and the parser's parse method
        depth: used + 2,
        limit: TREE_RECURSION_DEPTH.max(used),
    };
    match parser.parse() {
        Ok(node) => node,
        Err(Fail) => add(parser.tree, Xl::unparsed(text)),
    }
}

/// Parses into a fresh tree of formula nodes.
pub fn parse_formula_tree(text: &str, international: Option<&International>) -> (Tree<Xl>, NodeId) {
    let mut tree = Tree::new();
    let root = parse_formula(&mut tree, text, international);
    (tree, root)
}

/// `_ParseFailure`, `RecursionError`, `ValueError`, `IndexError`: all turn into the carrier.
#[derive(Debug)]
struct Fail;

type PResult<T> = Result<T, Fail>;

enum Callee {
    Name(String),
    Node(NodeId),
}

const SPACES: [char; 4] = [' ', '\t', '\r', '\n'];
const COMPARISONS: [&str; 6] = ["<=", ">=", "<>", "<", ">", "="];
/// `_RE_ERROR`: the error texts sorted by length, longest first, in a stable sort.
const ERRORS: [&str; 8] = ["#GETTING_DATA", "#DIV/0!", "#VALUE!", "#NULL!", "#NAME?", "#REF!", "#NUM!", "#N/A"];

fn operator(text: &str) -> XlBinaryOperator {
    match text {
        "=" => XlBinaryOperator::Eq,
        "<>" => XlBinaryOperator::Ne,
        "<" => XlBinaryOperator::Lt,
        "<=" => XlBinaryOperator::Le,
        ">" => XlBinaryOperator::Gt,
        ">=" => XlBinaryOperator::Ge,
        "&" => XlBinaryOperator::Concat,
        "+" => XlBinaryOperator::Add,
        "-" => XlBinaryOperator::Sub,
        "*" => XlBinaryOperator::Mul,
        "/" => XlBinaryOperator::Div,
        "^" => XlBinaryOperator::Pow,
        _ => XlBinaryOperator::Range,
    }
}

fn is_name_continuation(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '\\' | '?')
}

fn is_name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || matches!(c, '_' | '.' | '\\' | '?')
}

/// `_RE_NAME = [a-zA-Z_\\][a-zA-Z0-9_.\\?]*` at the start of `chars`: the length of the match.
fn match_name(chars: &[char]) -> usize {
    match chars.first() {
        Some(c) if c.is_ascii_alphabetic() || matches!(c, '_' | '\\') => {
            1 + chars[1..].iter().take_while(|c| is_name_continuation(**c)).count()
        }
        _ => 0,
    }
}

/// One character of a pattern compiled with `re.IGNORECASE` against a character of the input,
/// for the ASCII pattern characters the parser uses: besides the other case, Python also folds
/// the dotless and dotted i, the long s and the Kelvin sign.
fn ignorecase_eq(pattern: char, c: char) -> bool {
    if pattern.eq_ignore_ascii_case(&c) {
        return true;
    }
    match pattern.to_ascii_lowercase() {
        'i' => c == '\u{131}' || c == '\u{130}',
        's' => c == '\u{17f}',
        'k' => c == '\u{212a}',
        _ => false,
    }
}

fn ignorecase_prefix(chars: &[char], pattern: &str) -> Option<usize> {
    let mut k = 0;
    for p in pattern.chars() {
        if k >= chars.len() || !ignorecase_eq(p, chars[k]) {
            return None;
        }
        k += 1;
    }
    Some(k)
}

/// `_RE_BOOLEAN = TRUE|FALSE` with `re.IGNORECASE`.
fn match_boolean(chars: &[char]) -> Option<usize> {
    ignorecase_prefix(chars, "TRUE").or_else(|| ignorecase_prefix(chars, "FALSE"))
}

/// `_RE_NUMBER = (?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?` at the start of `chars`.
fn match_number(chars: &[char]) -> usize {
    let mut k = decimal_run(chars);
    if k > 0 {
        if chars.get(k) == Some(&'.') {
            k += 1;
            k += decimal_run(&chars[k..]);
        }
    } else if chars.first() == Some(&'.') {
        let digits = decimal_run(&chars[1..]);
        if digits == 0 {
            return 0;
        }
        k = 1 + digits;
    } else {
        return 0;
    }
    if matches!(chars.get(k), Some('e') | Some('E')) {
        let mut e = k + 1;
        if matches!(chars.get(e), Some('+') | Some('-')) {
            e += 1;
        }
        let digits = decimal_run(&chars[e..]);
        if digits > 0 {
            k = e + digits;
        }
    }
    k
}

/// `_RE_STRING = "(?:[^"]|"")*"` at the start of `chars`, with the backtracking of the regular
/// expression: an unterminated string ends at the first quote of its last doubled quote.
fn match_string(chars: &[char]) -> usize {
    if chars.first() != Some(&'"') {
        return 0;
    }
    let mut k = 1;
    let mut last_pair = None;
    loop {
        if k >= chars.len() {
            return match last_pair {
                Some(p) => p + 1,
                None => 0,
            };
        }
        if chars[k] != '"' {
            k += 1;
        } else if k + 1 < chars.len() && chars[k + 1] == '"' {
            last_pair = Some(k);
            k += 2;
        } else {
            return k + 1;
        }
    }
}

/// `_RE_A1 = (\$?)([A-Za-z]{1,3})(\$?)(\d+)`: the end of the match and its four groups.
fn match_a1(chars: &[char]) -> Option<(usize, bool, String, bool, String)> {
    let mut k = 0;
    let col_absolute = chars.first() == Some(&'$');
    if col_absolute {
        k += 1;
    }
    let letters = chars[k..].iter().take(3).take_while(|c| c.is_ascii_alphabetic()).count();
    if letters == 0 {
        return None;
    }
    let column: String = chars[k..k + letters].iter().collect();
    k += letters;
    let row_absolute = chars.get(k) == Some(&'$');
    if row_absolute {
        k += 1;
    }
    let digits = decimal_run(&chars[k..]);
    if digits == 0 {
        return None;
    }
    let row: String = chars[k..k + digits].iter().collect();
    Some((k + digits, col_absolute, column, row_absolute, row))
}

/// `_RE_COLUMN.fullmatch`: one to three ASCII letters.
fn is_column(name: &str) -> bool {
    (1..=3).contains(&name.len()) && name.chars().all(|c| c.is_ascii_alphabetic())
}

/// Python `float(raw)` of a number the parser matched, and whether it is whole.
fn number_value(raw: &str) -> PResult<Num> {
    if raw.contains(['.', 'e', 'E']) {
        let ascii = crate::scripts::base::pynum::decimal_digits(raw).ok_or(Fail)?;
        let value = pystr::float(&ascii).map_err(|_| Fail)?;
        if value.is_finite() && value.fract() == 0.0 {
            return Ok(Num::Int(crate::scripts::base::pynum::whole(value).ok_or(Fail)?));
        }
        Ok(Num::Float(value))
    } else {
        Ok(Num::Int(py_int(raw).ok_or(Fail)?))
    }
}

fn to_i64(value: &BigInt) -> PResult<i64> {
    // Python keeps any integer; a coordinate beyond 64 bits is a known divergence
    value.to_i64().ok_or(Fail)
}

struct Parser<'t, K: FormulaKind> {
    tree: &'t mut Tree<K>,
    src: Vec<char>,
    pos: usize,
    sep: String,
    lb: String,
    rb: String,
    spaced: bool,
    depth: usize,
    limit: usize,
}

impl<K: FormulaKind> Parser<'_, K> {
    // -- frames --------------------------------------------------------------------------------

    fn enter(&mut self, frames: usize) -> PResult<()> {
        if self.depth + frames > self.limit {
            return Err(Fail);
        }
        self.depth += frames;
        Ok(())
    }

    fn leave(&mut self, frames: usize) {
        self.depth -= frames;
    }

    fn probe(&self, frames: usize) -> PResult<()> {
        if self.depth + frames > self.limit {
            return Err(Fail);
        }
        Ok(())
    }

    fn framed<T>(&mut self, body: impl FnOnce(&mut Self) -> PResult<T>) -> PResult<T> {
        self.enter(1)?;
        let result = body(self);
        self.leave(1);
        result
    }

    /// Builds a node, as a constructor call in the method at the current depth.
    fn node(&mut self, node: Xl) -> PResult<NodeId> {
        self.probe(CTOR)?;
        Ok(add(self.tree, node))
    }

    // -- cursor --------------------------------------------------------------------------------

    fn at_end(&self) -> PResult<bool> {
        self.probe(1)?;
        Ok(self.pos >= self.src.len())
    }

    fn peek(&self) -> PResult<Option<char>> {
        self.probe(1)?;
        Ok(self.src.get(self.pos).copied())
    }

    /// `self._peek() == text`.
    fn peek_is(&self, text: &str) -> PResult<bool> {
        Ok(match self.peek()? {
            None => text.is_empty(),
            Some(c) => {
                let mut chars = text.chars();
                chars.next() == Some(c) && chars.next().is_none()
            }
        })
    }

    fn skip_spaces(&mut self) -> PResult<()> {
        self.probe(1)?;
        let mut moved = false;
        while self.pos < self.src.len() && SPACES.contains(&self.src[self.pos]) {
            self.pos += 1;
            moved = true;
        }
        self.spaced = moved;
        Ok(())
    }

    fn consume(&mut self, c: char) -> PResult<()> {
        self.framed(|p| {
            if p.peek()? != Some(c) {
                return Err(Fail);
            }
            p.pos += 1;
            p.skip_spaces()
        })
    }

    /// `_match`: advances over a match of the given length, if any.
    fn take_match(&mut self, length: usize) -> PResult<Option<String>> {
        self.framed(|p| {
            if length == 0 {
                return Ok(None);
            }
            let text: String = p.src[p.pos..p.pos + length].iter().collect();
            p.pos += length;
            p.skip_spaces()?;
            Ok(Some(text))
        })
    }

    fn starts_with(&self, text: &str) -> bool {
        let mut k = self.pos;
        for c in text.chars() {
            if self.src.get(k) != Some(&c) {
                return false;
            }
            k += 1;
        }
        true
    }

    fn find(&self, text: &str, start: usize) -> Option<usize> {
        let pattern: Vec<char> = text.chars().collect();
        if start > self.src.len() {
            return None;
        }
        if pattern.is_empty() {
            return Some(start);
        }
        (start..self.src.len()).find(|k| self.src[*k..].starts_with(&pattern))
    }

    fn rest(&self) -> &[char] {
        &self.src[self.pos.min(self.src.len())..]
    }

    fn begins_operand(&mut self) -> PResult<bool> {
        self.framed(|p| {
            let Some(c) = p.peek()? else {
                return Ok(false);
            };
            Ok("\"{#$'(".contains(c) || pystr::is_digit(c) || c == '.' || is_name_start(c))
        })
    }

    // -- grammar -------------------------------------------------------------------------------

    fn parse(&mut self) -> PResult<NodeId> {
        if self.src.first() == Some(&'=') {
            self.pos = 1;
        }
        let expression = self.parse_comparison()?;
        self.skip_spaces()?;
        if self.pos != self.src.len() {
            return Err(Fail);
        }
        Ok(expression)
    }

    fn binary(&mut self, level: fn(&mut Self) -> PResult<NodeId>, operators: &[&str]) -> PResult<NodeId> {
        self.framed(|p| {
            let mut left = level(p)?;
            while !p.at_end()? {
                let mut matched = None;
                for text in operators {
                    if p.starts_with(text) {
                        matched = Some(*text);
                        break;
                    }
                }
                let Some(text) = matched else {
                    return Ok(left);
                };
                p.pos += text.chars().count();
                p.skip_spaces()?;
                let right = level(p)?;
                left = p.node(Xl::binary(left, operator(text), right))?;
            }
            Ok(left)
        })
    }

    fn parse_comparison(&mut self) -> PResult<NodeId> {
        self.framed(|p| p.binary(Self::parse_concat, &COMPARISONS))
    }

    fn parse_concat(&mut self) -> PResult<NodeId> {
        self.framed(|p| p.binary(Self::parse_additive, &["&"]))
    }

    fn parse_additive(&mut self) -> PResult<NodeId> {
        self.framed(|p| p.binary(Self::parse_multiplicative, &["+", "-"]))
    }

    fn parse_multiplicative(&mut self) -> PResult<NodeId> {
        self.framed(|p| p.binary(Self::parse_power, &["*", "/"]))
    }

    fn parse_power(&mut self) -> PResult<NodeId> {
        self.framed(|p| p.binary(Self::parse_percent, &["^"]))
    }

    fn parse_percent(&mut self) -> PResult<NodeId> {
        self.framed(|p| {
            let mut left = p.parse_unary()?;
            while !p.at_end()? && p.peek()? == Some('%') {
                p.pos += 1;
                p.skip_spaces()?;
                left = p.node(Xl::unary(XlUnaryOperator::Percent, left))?;
            }
            Ok(left)
        })
    }

    fn parse_unary(&mut self) -> PResult<NodeId> {
        self.framed(|p| {
            if let Some(c @ ('-' | '+')) = p.peek()? {
                p.peek()?;
                let operator = if c == '-' { XlUnaryOperator::Neg } else { XlUnaryOperator::Pos };
                p.pos += 1;
                p.skip_spaces()?;
                let operand = p.parse_unary()?;
                return p.node(Xl::unary(operator, operand));
            }
            p.parse_isect()
        })
    }

    fn parse_isect(&mut self) -> PResult<NodeId> {
        self.framed(|p| {
            let mut left = p.parse_range()?;
            while !p.at_end()? {
                if !p.spaced || !p.begins_operand()? {
                    return Ok(left);
                }
                let right = p.parse_range()?;
                left = p.node(Xl::binary(left, XlBinaryOperator::Isect, right))?;
            }
            Ok(left)
        })
    }

    fn spells_whole_span(&mut self, left: NodeId, right: NodeId) -> PResult<bool> {
        self.probe(1)?;
        let l = self.tree.kind(left).as_xl();
        let r = self.tree.kind(right).as_xl();
        Ok(match (l, r) {
            (Some(Xl::Number { .. }), Some(Xl::Number { .. })) => true,
            (Some(Xl::DefinedName { name: a, .. }), Some(Xl::DefinedName { name: b, .. })) => is_column(a) && is_column(b),
            _ => false,
        })
    }

    fn parse_range(&mut self) -> PResult<NodeId> {
        self.framed(|p| {
            let mut left = p.parse_primary()?;
            while !p.at_end()? && p.peek()? == Some(':') {
                p.pos += 1;
                p.skip_spaces()?;
                let right = p.parse_primary()?;
                if p.spells_whole_span(left, right)? {
                    return Err(Fail);
                }
                left = p.node(Xl::binary(left, XlBinaryOperator::Range, right))?;
            }
            Ok(left)
        })
    }

    fn parse_primary(&mut self) -> PResult<NodeId> {
        self.framed(|p| {
            let c = p.peek()?;
            match c {
                Some('(') => {
                    p.pos += 1;
                    p.skip_spaces()?;
                    let inner = p.parse_union()?;
                    p.consume(')')?;
                    p.node(Xl::paren(inner))
                }
                Some('"') => p.parse_string_literal(),
                Some('#') => p.parse_error_literal(),
                Some('{') => p.parse_array(),
                Some(c) if pystr::is_digit(c) || c == '.' => p.parse_number(),
                _ => p.parse_reference_or_name(),
            }
        })
    }

    fn parse_union(&mut self) -> PResult<NodeId> {
        self.framed(|p| {
            let mut left = p.parse_comparison()?;
            while !p.at_end()? {
                let sep = p.sep.clone();
                if !p.peek_is(&sep)? {
                    break;
                }
                p.pos += 1;
                p.skip_spaces()?;
                let right = p.parse_comparison()?;
                left = p.node(Xl::binary(left, XlBinaryOperator::Union, right))?;
            }
            Ok(left)
        })
    }

    fn parse_number(&mut self) -> PResult<NodeId> {
        self.framed(|p| {
            let length = match_number(p.rest());
            let raw = p.take_match(length)?.ok_or(Fail)?;
            let value = number_value(&raw)?;
            p.node(Xl::Number { value, raw })
        })
    }

    fn parse_string_literal(&mut self) -> PResult<NodeId> {
        self.framed(|p| {
            let length = match_string(p.rest());
            let text = p.take_match(length)?.ok_or(Fail)?;
            let inner: String = {
                let chars: Vec<char> = text.chars().collect();
                chars[1..chars.len() - 1].iter().collect()
            };
            p.node(Xl::string(inner.replace("\"\"", "\"")))
        })
    }

    fn parse_error_literal(&mut self) -> PResult<NodeId> {
        self.framed(|p| {
            let length = ERRORS.iter().find_map(|e| ignorecase_prefix(p.rest(), e)).unwrap_or(0);
            let text = p.take_match(length)?.ok_or(Fail)?;
            p.node(Xl::error(pystr::upper(&text)))
        })
    }

    fn parse_array(&mut self) -> PResult<NodeId> {
        self.framed(|p| {
            p.consume('{')?;
            let mut rows: Vec<XlRow> = Vec::new();
            let mut row = vec![p.parse_array_item()?];
            while !p.at_end()? {
                let c = p.peek()?;
                if c == Some('}') {
                    break;
                }
                if c == Some(';') {
                    p.pos += 1;
                    p.skip_spaces()?;
                    rows.push(XlRow(std::mem::take(&mut row)));
                    row = vec![p.parse_array_item()?];
                    continue;
                }
                let sep = p.sep.clone();
                if p.peek_is(&sep)? {
                    p.pos += 1;
                    p.skip_spaces()?;
                    row.push(p.parse_array_item()?);
                    continue;
                }
                return Err(Fail);
            }
            p.consume('}')?;
            rows.push(XlRow(row));
            p.node(Xl::ArrayConstant { rows })
        })
    }

    fn parse_array_item(&mut self) -> PResult<NodeId> {
        self.framed(|p| {
            let c = p.peek()?;
            match c {
                Some('"') => return p.parse_string_literal(),
                Some('#') => return p.parse_error_literal(),
                Some(sign @ ('-' | '+')) => {
                    let negative = sign == '-';
                    p.pos += 1;
                    p.skip_spaces()?;
                    let number = p.parse_number()?;
                    let Some(Xl::Number { value, raw }) = p.tree.kind(number).as_xl().cloned() else {
                        return Err(Fail);
                    };
                    let (value, raw) = if negative {
                        (crate::scripts::base::pynum::neg(&value), format!("-{}", raw))
                    } else {
                        (value, raw)
                    };
                    return p.node(Xl::Number { value, raw });
                }
                _ => {}
            }
            if let Some(length) = match_boolean(p.rest()) {
                let end = p.pos + length;
                if end >= p.src.len() || !is_name_continuation(p.src[end]) {
                    let text: String = p.src[p.pos..end].iter().collect();
                    p.pos = end;
                    p.skip_spaces()?;
                    return p.node(Xl::Boolean { value: pystr::upper(&text) == "TRUE" });
                }
            }
            p.parse_number()
        })
    }

    fn parse_sheet_prefix(&mut self) -> PResult<Option<Vec<String>>> {
        self.framed(|p| {
            let start = p.pos;
            let Some(first) = p.parse_sheet_name()? else {
                if p.peek()? != Some('!') {
                    return Ok(None);
                }
                p.pos += 1;
                p.skip_spaces()?;
                return Ok(Some(Vec::new()));
            };
            let sheets = if p.peek()? == Some(':') {
                p.pos += 1;
                p.skip_spaces()?;
                let Some(second) = p.parse_sheet_name()? else {
                    p.pos = start;
                    return Ok(None);
                };
                vec![first, second]
            } else {
                vec![first]
            };
            if p.peek()? != Some('!') {
                p.pos = start;
                return Ok(None);
            }
            p.pos += 1;
            p.skip_spaces()?;
            Ok(Some(sheets))
        })
    }

    fn parse_sheet_name(&mut self) -> PResult<Option<String>> {
        self.framed(|p| {
            if p.peek()? == Some('\'') {
                let mut end = p.find("'", p.pos + 1);
                while let Some(e) = end {
                    if e + 1 < p.src.len() && p.src[e + 1] == '\'' {
                        end = p.find("'", e + 2);
                    } else {
                        break;
                    }
                }
                let Some(end) = end else {
                    return Err(Fail);
                };
                let name: String = p.src[p.pos + 1..end].iter().collect();
                p.pos = end + 1;
                return Ok(Some(name.replace("''", "'")));
            }
            let length = match_name(p.rest());
            if length == 0 {
                return Ok(None);
            }
            let name: String = p.src[p.pos..p.pos + length].iter().collect();
            p.pos += length;
            Ok(Some(name))
        })
    }

    fn parse_reference_or_name(&mut self) -> PResult<NodeId> {
        self.framed(|p| {
            let sheets = p.parse_sheet_prefix()?;
            if let Some(reference) = p.try_parse_r1c1(&sheets)? {
                return p.maybe_call(Callee::Node(reference));
            }
            if let Some(reference) = p.try_parse_a1(&sheets)? {
                return p.maybe_call(Callee::Node(reference));
            }
            let length = match_name(p.rest());
            let name = p.take_match(length)?.ok_or(Fail)?;
            if let Some(sheets) = sheets.filter(|s| !s.is_empty()) {
                let node = p.node(Xl::defined_name(name, Some(sheets[0].clone())))?;
                return p.maybe_call(Callee::Node(node));
            }
            let chars: Vec<char> = name.chars().collect();
            if match_boolean(&chars) == Some(chars.len()) {
                return p.node(Xl::Boolean { value: pystr::upper(&name) == "TRUE" });
            }
            p.maybe_call(Callee::Name(name))
        })
    }

    fn try_parse_a1(&mut self, sheets: &Option<Vec<String>>) -> PResult<Option<NodeId>> {
        self.framed(|p| {
            let Some((length, col_absolute, letters, row_absolute, digits)) = match_a1(p.rest()) else {
                return Ok(None);
            };
            let end = p.pos + length;
            if end < p.src.len() && is_name_continuation(p.src[end]) {
                return Ok(None);
            }
            p.pos = end;
            p.skip_spaces()?;
            // ref2rc, the generator and the lambda that reduce calls
            p.probe(3)?;
            let (_, col) = ref2rc(&format!("{}1", letters)).map_err(|_| Fail)?;
            let row = to_i64(&py_int(&digits).ok_or(Fail)?)?;
            p.node(Xl::A1Reference {
                sheets: sheets.clone(),
                row,
                col,
                relative_row: !row_absolute,
                relative_col: !col_absolute,
            })
            .map(Some)
        })
    }

    fn try_parse_r1c1(&mut self, sheets: &Option<Vec<String>>) -> PResult<Option<NodeId>> {
        self.framed(|p| {
            let start = p.pos;
            if !matches!(p.peek()?, Some('R' | 'r')) {
                return Ok(None);
            }
            p.pos += 1;
            let (row_relative, row) = p.try_parse_r1c1_axis()?;
            if !matches!(p.peek()?, Some('C' | 'c')) {
                p.pos = start;
                return Ok(None);
            }
            p.pos += 1;
            let (col_relative, col) = p.try_parse_r1c1_axis()?;
            if p.pos < p.src.len() && is_name_continuation(p.src[p.pos]) {
                p.pos = start;
                return Ok(None);
            }
            p.skip_spaces()?;
            p.node(Xl::R1C1Reference {
                sheets: sheets.clone(),
                row,
                col,
                relative_row: row_relative,
                relative_col: col_relative,
            })
            .map(Some)
        })
    }

    fn try_parse_r1c1_axis(&mut self) -> PResult<(bool, i64)> {
        self.framed(|p| {
            let lb = p.lb.clone();
            if p.peek_is(&lb)? {
                let rb = p.rb.clone();
                let Some(end) = p.find(&rb, p.pos) else {
                    return Err(Fail);
                };
                if end < p.pos + 1 {
                    // a slice that ends before it starts is empty, and int('') raises
                    return Err(Fail);
                }
                let inner: String = p.src[p.pos + 1..end].iter().collect();
                let offset = to_i64(&py_int(&inner).ok_or(Fail)?)?;
                p.pos = end + 1;
                return Ok((true, offset));
            }
            let digits = p.src[p.pos..].iter().take_while(|c| pystr::is_digit(**c)).count();
            if digits == 0 {
                return Ok((true, 0));
            }
            let text: String = p.src[p.pos..p.pos + digits].iter().collect();
            let value = to_i64(&py_int(&text).ok_or(Fail)?)?;
            p.pos += digits;
            Ok((false, value))
        })
    }

    fn maybe_call(&mut self, callee: Callee) -> PResult<NodeId> {
        self.framed(|p| {
            if p.at_end()? || p.peek()? != Some('(') {
                return match callee {
                    Callee::Node(node) => Ok(node),
                    Callee::Name(name) => p.node(Xl::defined_name(name, None)),
                };
            }
            p.pos += 1;
            p.skip_spaces()?;
            let mut arguments = Vec::new();
            if p.peek()? == Some(')') {
                p.pos += 1;
                p.skip_spaces()?;
                return p.node(call(callee, arguments));
            }
            loop {
                let sep = p.sep.clone();
                if sep.is_empty() && p.pos >= p.src.len() {
                    // an empty separator matches the end of the text, where the reference adds
                    // missing arguments forever (bugs/office-formula.md)
                    return Err(Fail);
                }
                if p.peek_is(&sep)? || p.peek()? == Some(')') {
                    arguments.push(p.node(Xl::MissingArgument {})?);
                } else {
                    arguments.push(p.parse_comparison()?);
                }
                if p.peek_is(&sep)? {
                    p.pos += 1;
                    p.skip_spaces()?;
                    continue;
                }
                p.consume(')')?;
                return p.node(call(callee, arguments));
            }
        })
    }
}

fn call(callee: Callee, arguments: Vec<NodeId>) -> Xl {
    match callee {
        Callee::Name(name) => Xl::call(name, arguments),
        Callee::Node(node) => Xl::call_node(node, arguments),
    }
}
