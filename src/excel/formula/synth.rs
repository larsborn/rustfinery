//! Port of `refinery/lib/excel/formula/synth.py`: prints the formula model as one line of formula
//! text without the leading `=`. Parentheses are emitted only where the precedence table demands
//! them; a union is always wrapped, the formula root included.
//!
//! The reference prints under a recursion limit of `TREE_RECURSION_DEPTH` frames and raises
//! `RecursionError` for a tree that nests deeper (a long chain of operators decoded from a
//! token stream is enough); the frames are counted here as there, and the error is
//! [`Failure::Recursion`].

use num_bigint::BigInt;
use num_traits::FromPrimitive;

use super::model::{FormulaKind, Xl, XlBinaryOperator, XlUnaryOperator};
use super::parse::International;
use crate::excel::common::column_letters;
use crate::scripts::base::pynum::{self, Num};
use crate::scripts::base::synth::no_visit_method;
use crate::scripts::base::{pystr, Failure, NodeId, SynthBuffer, Tree, TREE_RECURSION_DEPTH};

/// The frames below the call of `synthesize_formula` in the reference when it is called from a
/// plain function of a script (the vector generator); see [`FormulaSynthesizer::convert_framed`].
pub const SYNTH_BASE_FRAMES: usize = 8;

fn binary_precedence(op: XlBinaryOperator) -> u8 {
    use XlBinaryOperator::*;
    match op {
        Eq | Ne | Lt | Le | Gt | Ge => 1,
        Concat => 2,
        Add | Sub => 3,
        Mul | Div => 4,
        Pow => 5,
        Union => 8,
        Isect => 9,
        Range => 10,
    }
}

fn unary_precedence(op: XlUnaryOperator) -> u8 {
    match op {
        XlUnaryOperator::Neg | XlUnaryOperator::Pos => 7,
        XlUnaryOperator::Percent => 6,
    }
}

/// `_RE_BARE_SHEET.fullmatch(name)`.
fn is_bare_sheet(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '\\' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '\\' | '?'))
}

fn sheet_token(name: &str) -> String {
    if is_bare_sheet(name) {
        return name.to_string();
    }
    format!("'{}'", name.replace('\'', "''"))
}

fn qualify(sheets: &[String]) -> String {
    let tokens: Vec<String> = sheets.iter().map(|s| sheet_token(s)).collect();
    format!("{}!", tokens.join(":"))
}

/// Python `float(text)` for the spelling of a number, digits of any script included.
fn py_float(text: &str) -> Option<f64> {
    let ascii = pynum::decimal_digits(pystr::strip(text))?;
    pystr::float(&ascii).ok()
}

/// Python `float == int | float`.
fn float_equals(f: f64, value: &Num) -> bool {
    match value {
        Num::Float(v) => f == *v,
        Num::Int(i) => f.is_finite() && f.fract() == 0.0 && BigInt::from_f64(f).as_ref() == Some(i),
        Num::Complex(re, im) => *im == 0.0 && f == *re,
    }
}

/// `FormulaSynthesizer`.
pub struct FormulaSynthesizer {
    sep: String,
    lb: String,
    rb: String,
    buffer: SynthBuffer,
    depth: usize,
    limit: usize,
}

type SResult = Result<(), Failure>;

impl FormulaSynthesizer {
    pub fn new(international: Option<&International>) -> FormulaSynthesizer {
        let default = International::default();
        let international = international.unwrap_or(&default);
        FormulaSynthesizer {
            sep: international.list_separator.clone(),
            lb: international.left_bracket.clone(),
            rb: international.right_bracket.clone(),
            buffer: SynthBuffer::default(),
            depth: 0,
            limit: TREE_RECURSION_DEPTH,
        }
    }

    /// `convert`: the formula text of the tree at `node`.
    pub fn convert<K: FormulaKind>(&mut self, tree: &Tree<K>, node: NodeId) -> Result<String, Failure> {
        self.convert_framed(tree, node, SYNTH_BASE_FRAMES)
    }

    /// [`FormulaSynthesizer::convert`] for a caller that is `used` frames deep in the reference.
    pub fn convert_framed<K: FormulaKind>(&mut self, tree: &Tree<K>, node: NodeId, used: usize) -> Result<String, Failure> {
        self.buffer.reset();
        self.limit = TREE_RECURSION_DEPTH.max(used);
        // FormulaSynthesizer.convert, Synthesizer.convert
        self.depth = used + 2;
        let wrap = matches!(tree.kind(node).as_xl(), Some(Xl::BinaryExpression { operator: XlBinaryOperator::Union, .. }));
        let result = if wrap {
            // the reference wraps the root in a new parenthesis node and prints that
            if self.depth - 1 + 4 > self.limit {
                Err(Failure::Recursion)
            } else {
                self.visit_with(tree, |s, tree| {
                    s.write("(");
                    s.visit(tree, node)?;
                    s.write(")");
                    Ok(())
                })
            }
        } else {
            self.visit(tree, node)
        };
        result?;
        Ok(self.buffer.take())
    }

    fn write(&mut self, text: &str) {
        self.buffer.write(text);
    }

    fn enter(&mut self, frames: usize) -> SResult {
        if self.depth + frames > self.limit {
            return Err(Failure::Recursion);
        }
        self.depth += frames;
        Ok(())
    }

    fn probe(&self, frames: usize) -> SResult {
        if self.depth + frames > self.limit {
            return Err(Failure::Recursion);
        }
        Ok(())
    }

    /// `Synthesizer.visit`, `Visitor.visit` and the handler, which `body` is.
    fn visit_with<K: FormulaKind>(&mut self, tree: &Tree<K>, body: impl FnOnce(&mut Self, &Tree<K>) -> SResult) -> SResult {
        self.enter(1)?;
        // has_spelling
        self.probe(1)?;
        self.enter(2)?;
        let result = body(self, tree);
        self.depth -= 3;
        result
    }

    fn visit<K: FormulaKind>(&mut self, tree: &Tree<K>, node: NodeId) -> SResult {
        let Some(xl) = tree.kind(node).as_xl() else {
            self.enter(1)?;
            self.probe(2)?;
            self.depth -= 1;
            return Err(Failure::Error(no_visit_method(tree, node)));
        };
        let xl = xl.clone();
        self.visit_with(tree, |s, tree| s.handle(tree, &xl))
    }

    fn emit_operand<K: FormulaKind>(&mut self, tree: &Tree<K>, operand: Option<NodeId>, parent: u8, left: bool) -> SResult {
        let Some(operand) = operand else {
            return Ok(());
        };
        self.enter(1)?;
        let result = self.emit_operand_inner(tree, operand, parent, left);
        self.depth -= 1;
        result
    }

    fn emit_operand_inner<K: FormulaKind>(&mut self, tree: &Tree<K>, operand: NodeId, parent: u8, left: bool) -> SResult {
        let wrap = match tree.kind(operand).as_xl() {
            Some(Xl::BinaryExpression { operator, .. }) => {
                if *operator == XlBinaryOperator::Union {
                    true
                } else {
                    let precedence = binary_precedence(*operator);
                    precedence < parent || (precedence == parent && !left)
                }
            }
            Some(Xl::UnaryExpression { operator, .. }) => unary_precedence(*operator) < parent,
            _ => false,
        };
        if wrap {
            self.probe(1)?;
            self.write("(");
            self.visit(tree, operand)?;
            self.write(")");
            return Ok(());
        }
        self.visit(tree, operand)
    }

    fn handle<K: FormulaKind>(&mut self, tree: &Tree<K>, node: &Xl) -> SResult {
        match node {
            Xl::Number { value, raw } => {
                // _format_number, _write
                self.probe(1)?;
                let text = match py_float(raw) {
                    Some(f) if float_equals(f, value) => raw.clone(),
                    _ => match value {
                        Num::Int(i) => pynum::int_str(i).map_err(Failure::Error)?,
                        Num::Float(f) => crate::value::float_repr(*f),
                        other => pynum::num_str(other).map_err(Failure::Error)?,
                    },
                };
                self.write(&text);
            }
            Xl::String { value } => {
                self.probe(1)?;
                self.write(&format!("\"{}\"", value.replace('"', "\"\"")));
            }
            Xl::Boolean { value } => {
                self.probe(1)?;
                self.write(if *value { "TRUE" } else { "FALSE" });
            }
            Xl::Error { value } => {
                self.probe(1)?;
                self.write(value);
            }
            Xl::BinaryExpression { left, operator, right } => {
                let precedence = binary_precedence(*operator);
                self.emit_operand(tree, *left, precedence, true)?;
                self.probe(1)?;
                self.write(operator.value());
                self.emit_operand(tree, *right, precedence, false)?;
            }
            Xl::UnaryExpression { operator, operand } => {
                let precedence = unary_precedence(*operator);
                if *operator == XlUnaryOperator::Percent {
                    self.emit_operand(tree, *operand, precedence, false)?;
                    self.probe(1)?;
                    self.write(operator.value());
                    return Ok(());
                }
                self.probe(1)?;
                self.write(operator.value());
                self.emit_operand(tree, *operand, precedence, true)?;
            }
            Xl::ParenExpression { operand } => {
                self.probe(1)?;
                self.write("(");
                if let Some(operand) = operand {
                    self.visit(tree, *operand)?;
                }
                self.write(")");
            }
            Xl::MissingArgument {} => {}
            Xl::UnparsedFormula { text } => {
                self.probe(1)?;
                self.write(text);
            }
            Xl::A1Reference { sheets, row, col, relative_row, relative_col } => {
                if let Some(sheets) = sheets {
                    // _qualify, the generator that join consumes, _sheet_token
                    if !sheets.is_empty() {
                        self.probe(3)?;
                    } else {
                        self.probe(2)?;
                    }
                    self.write(&qualify(sheets));
                }
                self.probe(1)?;
                let column = column_letters(*col);
                let row = if *relative_row { row.to_string() } else { format!("${}", row) };
                let col = if *relative_col { column } else { format!("${}", column) };
                self.write(&format!("{}{}", col, row));
            }
            Xl::R1C1Reference { sheets, row, col, relative_row, relative_col } => {
                if let Some(sheets) = sheets {
                    if !sheets.is_empty() {
                        self.probe(3)?;
                    } else {
                        self.probe(2)?;
                    }
                    self.write(&qualify(sheets));
                }
                self.probe(1)?;
                let text = format!("{}{}", self.axis("R", *row, *relative_row), self.axis("C", *col, *relative_col));
                self.write(&text);
            }
            Xl::DefinedName { name, sheet } => {
                if let Some(sheet) = sheet {
                    self.probe(3)?;
                    self.write(&qualify(std::slice::from_ref(sheet)));
                }
                self.probe(1)?;
                self.write(name);
            }
            Xl::FunctionCall { name, callee, arguments } => {
                match callee {
                    None => {
                        self.probe(1)?;
                        self.write(name);
                    }
                    Some(callee) => self.visit(tree, *callee)?,
                }
                self.probe(1)?;
                self.write("(");
                for (index, argument) in arguments.iter().enumerate() {
                    if index > 0 {
                        let sep = self.sep.clone();
                        self.write(&sep);
                    }
                    self.emit_operand(tree, Some(*argument), 0, false)?;
                }
                self.write(")");
            }
            Xl::ArrayConstant { rows } => {
                self.probe(1)?;
                self.write("{");
                for (rindex, row) in rows.iter().enumerate() {
                    if rindex > 0 {
                        self.write(";");
                    }
                    for (cindex, item) in row.0.iter().enumerate() {
                        if cindex > 0 {
                            let sep = self.sep.clone();
                            self.write(&sep);
                        }
                        self.visit(tree, *item)?;
                    }
                }
                self.write("}");
            }
        }
        Ok(())
    }

    fn axis(&self, letter: &str, value: i64, relative: bool) -> String {
        if !relative {
            return format!("{}{}", letter, value);
        }
        if value != 0 {
            return format!("{}{}{}{}", letter, self.lb, value, self.rb);
        }
        letter.to_string()
    }
}

/// `synthesize_formula`: one line of formula text without the leading `=`.
pub fn synthesize_formula<K: FormulaKind>(tree: &Tree<K>, node: NodeId, international: Option<&International>) -> Result<String, Failure> {
    FormulaSynthesizer::new(international).convert(tree, node)
}
