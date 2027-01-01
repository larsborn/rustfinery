//! Port of `refinery/lib/excel/formula/model.py`: the AST model for Excel formulas, a family of
//! expression nodes on [`crate::scripts::base::Tree`].
//!
//! Every node class of the reference is a variant of [`Xl`]. A language that holds formula
//! nodes in a tree of its own node enum (the XLM model holds them under its cells) implements
//! [`FormulaKind`] for that enum; the parser, the synthesizer and the RPN decoders are generic
//! over it.

use crate::scripts::base::pynum::Num;
use crate::scripts::base::{Kind, NodeId, Tree, TupleItem};

/// `XlBinaryOperator`: an operator written between two operands.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum XlBinaryOperator {
    Add,
    Sub,
    Mul,
    Div,
    Pow,
    Concat,
    Range,
    Isect,
    Union,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl XlBinaryOperator {
    /// The value of the member in the reference (`XlBinaryOperator.ADD.value`).
    pub fn value(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Pow => "^",
            Self::Concat => "&",
            Self::Range => ":",
            Self::Isect => " ",
            Self::Union => ",",
            Self::Eq => "=",
            Self::Ne => "<>",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        }
    }

    /// The name of the member in the reference (`XlBinaryOperator.ADD.name`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Add => "ADD",
            Self::Sub => "SUB",
            Self::Mul => "MUL",
            Self::Div => "DIV",
            Self::Pow => "POW",
            Self::Concat => "CONCAT",
            Self::Range => "RANGE",
            Self::Isect => "ISECT",
            Self::Union => "UNION",
            Self::Eq => "EQ",
            Self::Ne => "NE",
            Self::Lt => "LT",
            Self::Le => "LE",
            Self::Gt => "GT",
            Self::Ge => "GE",
        }
    }

    /// The member with the given value (`XlBinaryOperator(text)`).
    pub fn from_value(text: &str) -> Option<Self> {
        Some(match text {
            "+" => Self::Add,
            "-" => Self::Sub,
            "*" => Self::Mul,
            "/" => Self::Div,
            "^" => Self::Pow,
            "&" => Self::Concat,
            ":" => Self::Range,
            " " => Self::Isect,
            "," => Self::Union,
            "=" => Self::Eq,
            "<>" => Self::Ne,
            "<" => Self::Lt,
            "<=" => Self::Le,
            ">" => Self::Gt,
            ">=" => Self::Ge,
            _ => return None,
        })
    }

    /// Whether this is one of the six comparisons.
    pub fn is_comparison(self) -> bool {
        matches!(self, Self::Eq | Self::Ne | Self::Lt | Self::Le | Self::Gt | Self::Ge)
    }
}

/// `XlUnaryOperator`: an operator written before or after one operand.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum XlUnaryOperator {
    Neg,
    Pos,
    Percent,
}

impl XlUnaryOperator {
    pub fn value(self) -> &'static str {
        match self {
            Self::Neg => "-",
            Self::Pos => "+",
            Self::Percent => "%",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Neg => "NEG",
            Self::Pos => "POS",
            Self::Percent => "PERCENT",
        }
    }

    pub fn from_value(text: &str) -> Option<Self> {
        Some(match text {
            "-" => Self::Neg,
            "+" => Self::Pos,
            "%" => Self::Percent,
            _ => return None,
        })
    }
}

/// One row of an [`Xl::ArrayConstant`]: a tuple of literal nodes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct XlRow(pub Vec<NodeId>);

impl TupleItem for XlRow {
    fn slots(&self, out: &mut Vec<Option<NodeId>>) {
        out.extend(self.0.iter().map(|id| Some(*id)));
    }

    fn slots_mut(&mut self, f: &mut dyn FnMut(&mut Option<NodeId>)) {
        for id in self.0.iter_mut() {
            let mut slot = Some(*id);
            f(&mut slot);
            if let Some(new) = slot {
                *id = new;
            }
        }
    }
}

crate::script_nodes! {
    /// The formula node classes of the reference, fields in dataclass order.
    pub enum Xl {
        /// `XlNumber(value, raw)`; `raw` is the spelling the parser read, empty otherwise.
        Number = "XlNumber" { value: Num, raw: String },
        String = "XlString" { value: String },
        Boolean = "XlBoolean" { value: bool },
        /// An error literal such as `#N/A`.
        Error = "XlError" { value: String },
        BinaryExpression = "XlBinaryExpression" {
            #[child] left: Option<NodeId>,
            operator: XlBinaryOperator,
            #[child] right: Option<NodeId>,
        },
        UnaryExpression = "XlUnaryExpression" {
            operator: XlUnaryOperator,
            #[child] operand: Option<NodeId>,
        },
        ParenExpression = "XlParenExpression" { #[child] operand: Option<NodeId> },
        /// `sheets` is `None` for a local reference, one name for a qualified reference and two
        /// for a 3-D span; `row` and `col` are one-based.
        A1Reference = "XlA1Reference" {
            sheets: Option<Vec<String>>,
            row: i64,
            col: i64,
            relative_row: bool,
            relative_col: bool,
        },
        /// Where a relative flag is set, the number on that axis is an offset.
        R1C1Reference = "XlR1C1Reference" {
            sheets: Option<Vec<String>>,
            row: i64,
            col: i64,
            relative_row: bool,
            relative_col: bool,
        },
        DefinedName = "XlDefinedName" { name: String, sheet: Option<String> },
        /// The callee of the reference is `str | XlDefinedName | XlA1Reference |
        /// XlR1C1Reference`: a node callee is the child `callee`, a text callee is `name` with
        /// `callee` set to `None`.
        FunctionCall = "XlFunctionCall" {
            name: String,
            #[child] callee: Option<NodeId>,
            #[child] arguments: Vec<NodeId>,
        },
        MissingArgument = "XlMissingArgument" {},
        ArrayConstant = "XlArrayConstant" { #[child] rows: Vec<XlRow> },
        UnparsedFormula = "XlUnparsedFormula" { text: String },
    }
}

impl Xl {
    /// `XlNumber(value=...)` without a spelling.
    pub fn number(value: Num) -> Xl {
        Xl::Number { value, raw: String::new() }
    }

    pub fn string(value: impl Into<String>) -> Xl {
        Xl::String { value: value.into() }
    }

    pub fn error(value: impl Into<String>) -> Xl {
        Xl::Error { value: value.into() }
    }

    pub fn binary(left: NodeId, operator: XlBinaryOperator, right: NodeId) -> Xl {
        Xl::BinaryExpression { left: Some(left), operator, right: Some(right) }
    }

    pub fn unary(operator: XlUnaryOperator, operand: NodeId) -> Xl {
        Xl::UnaryExpression { operator, operand: Some(operand) }
    }

    pub fn paren(operand: NodeId) -> Xl {
        Xl::ParenExpression { operand: Some(operand) }
    }

    pub fn defined_name(name: impl Into<String>, sheet: Option<String>) -> Xl {
        Xl::DefinedName { name: name.into(), sheet }
    }

    /// A call whose callee is a function name.
    pub fn call(name: impl Into<String>, arguments: Vec<NodeId>) -> Xl {
        Xl::FunctionCall { name: name.into(), callee: None, arguments }
    }

    /// A call whose callee is a node (a defined name or a reference).
    pub fn call_node(callee: NodeId, arguments: Vec<NodeId>) -> Xl {
        Xl::FunctionCall { name: String::new(), callee: Some(callee), arguments }
    }

    pub fn unparsed(text: impl Into<String>) -> Xl {
        Xl::UnparsedFormula { text: text.into() }
    }

    /// Whether the node is one of the literal classes (`XlLiteral`).
    pub fn is_literal(&self) -> bool {
        matches!(self, Xl::Number { .. } | Xl::String { .. } | Xl::Boolean { .. } | Xl::Error { .. })
    }
}

/// A node enum that can hold formula nodes: [`Xl`] itself, or the node enum of a language that
/// embeds formulas (implement `Kind` for it by hand and delegate to `Xl` for the formula
/// variant).
pub trait FormulaKind: Kind {
    /// The formula node, if this node is one.
    fn as_xl(&self) -> Option<&Xl>;
    fn as_xl_mut(&mut self) -> Option<&mut Xl>;
    /// Wraps a formula node.
    fn from_xl(xl: Xl) -> Self;
}

impl FormulaKind for Xl {
    fn as_xl(&self) -> Option<&Xl> {
        Some(self)
    }

    fn as_xl_mut(&mut self) -> Option<&mut Xl> {
        Some(self)
    }

    fn from_xl(xl: Xl) -> Self {
        xl
    }
}

/// A tree that holds nothing but formula nodes.
pub type XlTree = Tree<Xl>;

/// The formula node `id` stands for, if it is one.
pub fn xl<K: FormulaKind>(tree: &Tree<K>, id: NodeId) -> Option<&Xl> {
    tree.kind(id).as_xl()
}

/// Adds a formula node to the tree.
pub fn add<K: FormulaKind>(tree: &mut Tree<K>, node: Xl) -> NodeId {
    tree.add(K::from_xl(node))
}

/// `XlParenExpression.canonical_form` and `XlFunctionCall.canonical_form`, as a predicate:
/// whether the node is a transparent wrapper (a parenthesis) when programs are compared.
pub fn is_transparent<K: FormulaKind>(tree: &Tree<K>, id: NodeId) -> bool {
    matches!(xl(tree, id), Some(Xl::ParenExpression { .. }))
}

/// A readable dump of a formula tree, used by the tests: the class name and the value fields
/// of every node, children in parentheses.
pub fn dump<K: FormulaKind>(tree: &Tree<K>, id: NodeId) -> String {
    use crate::scripts::base::pynum::num_str;
    let q = |s: &str| json_ascii(s);
    let sheets = |s: &Option<Vec<String>>| match s {
        None => "None".to_string(),
        Some(v) => format!("({})", v.iter().map(|x| q(x)).collect::<Vec<_>>().join(",")),
    };
    let Some(node) = xl(tree, id) else {
        return tree.name(id).to_string();
    };
    match node {
        Xl::Number { value, raw } => {
            let v = match value {
                Num::Float(f) => format!("float:{}", crate::value::float_repr(*f)),
                other => format!("int:{}", num_str(other).unwrap_or_default()),
            };
            format!("Number({},{})", v, q(raw))
        }
        Xl::String { value } => format!("String({})", q(value)),
        Xl::Boolean { value } => format!("Boolean({})", if *value { "True" } else { "False" }),
        Xl::Error { value } => format!("Error({})", q(value)),
        Xl::BinaryExpression { left, operator, right } => format!(
            "Binary({},{},{})",
            opt_dump(tree, *left),
            operator.name(),
            opt_dump(tree, *right)
        ),
        Xl::UnaryExpression { operator, operand } => format!("Unary({},{})", operator.name(), opt_dump(tree, *operand)),
        Xl::ParenExpression { operand } => format!("Paren({})", opt_dump(tree, *operand)),
        Xl::A1Reference { sheets: s, row, col, relative_row, relative_col } => format!(
            "A1({},{},{},{},{})",
            sheets(s),
            row,
            col,
            py_bool(*relative_row),
            py_bool(*relative_col)
        ),
        Xl::R1C1Reference { sheets: s, row, col, relative_row, relative_col } => format!(
            "R1C1({},{},{},{},{})",
            sheets(s),
            row,
            col,
            py_bool(*relative_row),
            py_bool(*relative_col)
        ),
        Xl::DefinedName { name, sheet } => format!(
            "Name({},{})",
            q(name),
            match sheet {
                None => "None".to_string(),
                Some(s) => q(s),
            }
        ),
        Xl::FunctionCall { name, callee, arguments } => {
            let callee = match callee {
                Some(c) => dump(tree, *c),
                None => q(name),
            };
            let args: Vec<String> = arguments.iter().map(|a| dump(tree, *a)).collect();
            format!("Call({},[{}])", callee, args.join(","))
        }
        Xl::MissingArgument {} => "Missing".to_string(),
        Xl::ArrayConstant { rows } => {
            let rows: Vec<String> = rows
                .iter()
                .map(|r| format!("({})", r.0.iter().map(|x| dump(tree, *x)).collect::<Vec<_>>().join(",")))
                .collect();
            format!("Array([{}])", rows.join(","))
        }
        Xl::UnparsedFormula { text } => format!("Unparsed({})", q(text)),
    }
}

fn opt_dump<K: FormulaKind>(tree: &Tree<K>, id: Option<NodeId>) -> String {
    match id {
        Some(id) => dump(tree, id),
        None => "None".to_string(),
    }
}

/// Python `json.dumps(text)` (with `ensure_ascii`), reading stored surrogates as surrogates.
pub fn json_ascii(text: &str) -> String {
    use crate::scripts::base::pystr::ord;
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x80 => out.push(c),
            c => {
                let code = ord(c);
                if code >= 0x10000 {
                    let v = code - 0x10000;
                    out.push_str(&format!("\\u{:04x}\\u{:04x}", 0xD800 + (v >> 10), 0xDC00 + (v & 0x3FF)));
                } else {
                    out.push_str(&format!("\\u{:04x}", code));
                }
            }
        }
    }
    out.push('"');
    out
}

fn py_bool(b: bool) -> &'static str {
    if b {
        "True"
    } else {
        "False"
    }
}
