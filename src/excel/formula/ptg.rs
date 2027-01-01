//! Port of `refinery/lib/excel/formula/ptg.py`: the `Ptg` token table with the value-class bits
//! masked away, and the stack machine that folds an RPN token stream into the formula model.
//! The operand layouts of the container families live in [`super::biff`] and [`super::xlsb`];
//! here they are the arms of [`Family`].

use num_bigint::BigInt;

use super::functions::builtin_function;
use super::model::{add, FormulaKind, Xl, XlBinaryOperator, XlUnaryOperator};
use crate::excel::common::{error_text, BiffVersion};
use crate::scripts::base::pynum::{self, Num};
use crate::scripts::base::pystr::{self, Errors};
use crate::scripts::base::{NodeId, Tree};

/// `Ptg`: the base ptg values after the value-class bits are masked off.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum Ptg {
    Exp = 0x01,
    Tbl = 0x02,
    Add = 0x03,
    Sub = 0x04,
    Mul = 0x05,
    Div = 0x06,
    Pow = 0x07,
    Concat = 0x08,
    Lt = 0x09,
    Le = 0x0A,
    Eq = 0x0B,
    Ge = 0x0C,
    Gt = 0x0D,
    Ne = 0x0E,
    Isect = 0x0F,
    Union = 0x10,
    Range = 0x11,
    Uplus = 0x12,
    Uminus = 0x13,
    Percent = 0x14,
    Paren = 0x15,
    MissArg = 0x16,
    Str = 0x17,
    Extended = 0x18,
    Attr = 0x19,
    Sheet = 0x1A,
    EndSheet = 0x1B,
    Err = 0x1C,
    Bool = 0x1D,
    Int = 0x1E,
    Num = 0x1F,
    Array = 0x20,
    Func = 0x21,
    FuncVar = 0x22,
    Name = 0x23,
    Ref = 0x24,
    Area = 0x25,
    MemArea = 0x26,
    MemErr = 0x27,
    MemNoMem = 0x28,
    MemFunc = 0x29,
    RefErr = 0x2A,
    AreaErr = 0x2B,
    RefN = 0x2C,
    AreaN = 0x2D,
    MemAreaN = 0x2E,
    MemNoMemN = 0x2F,
    FuncCE = 0x38,
    NameX = 0x39,
    Ref3d = 0x3A,
    Area3d = 0x3B,
    RefErr3d = 0x3C,
    AreaErr3d = 0x3D,
}

impl Ptg {
    pub fn from_value(value: u8) -> Option<Ptg> {
        use Ptg::*;
        const ALL: [Ptg; 53] = [
            Exp, Tbl, Add, Sub, Mul, Div, Pow, Concat, Lt, Le, Eq, Ge, Gt, Ne, Isect, Union, Range, Uplus, Uminus, Percent,
            Paren, MissArg, Str, Extended, Attr, Sheet, EndSheet, Err, Bool, Int, Num, Array, Func, FuncVar, Name, Ref, Area,
            MemArea, MemErr, MemNoMem, MemFunc, RefErr, AreaErr, RefN, AreaN, MemAreaN, MemNoMemN, FuncCE, NameX, Ref3d,
            Area3d, RefErr3d, AreaErr3d,
        ];
        ALL.iter().copied().find(|p| *p as u8 == value)
    }
}

/// `RpnError`: a formula token stream that cannot be decoded in full.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpnError(pub String);

impl std::fmt::Display for RpnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RpnError {}

impl From<RpnError> for crate::error::Error {
    fn from(e: RpnError) -> Self {
        crate::error::Error::Value(e.0)
    }
}

pub type RpnResult<T> = Result<T, RpnError>;

fn err<T>(message: impl Into<String>) -> RpnResult<T> {
    Err(RpnError(message.into()))
}

/// `base_ptg`: strips the value-class bits off a raw token byte.
pub fn base_ptg(token: u8) -> RpnResult<Ptg> {
    let base = if token < 0x20 { token } else { (token | 0x20) & 0x3F };
    Ptg::from_value(base).ok_or_else(|| RpnError(format!("the byte {:#x} names no token", token)))
}

pub const ATTR_VOLATILE: u8 = 0x01;
pub const ATTR_IF: u8 = 0x02;
pub const ATTR_CHOOSE: u8 = 0x04;
pub const ATTR_SKIP: u8 = 0x08;
pub const ATTR_SUM: u8 = 0x10;
pub const ATTR_ASSIGN: u8 = 0x20;
pub const ATTR_SPACE: u8 = 0x40;

fn binary_operator(token: Ptg) -> Option<XlBinaryOperator> {
    use XlBinaryOperator as B;
    Some(match token {
        Ptg::Add => B::Add,
        Ptg::Sub => B::Sub,
        Ptg::Mul => B::Mul,
        Ptg::Div => B::Div,
        Ptg::Pow => B::Pow,
        Ptg::Concat => B::Concat,
        Ptg::Lt => B::Lt,
        Ptg::Le => B::Le,
        Ptg::Eq => B::Eq,
        Ptg::Ge => B::Ge,
        Ptg::Gt => B::Gt,
        Ptg::Ne => B::Ne,
        Ptg::Isect => B::Isect,
        Ptg::Union => B::Union,
        Ptg::Range => B::Range,
        _ => return None,
    })
}

fn unary_operator(token: Ptg) -> Option<XlUnaryOperator> {
    Some(match token {
        Ptg::Uplus => XlUnaryOperator::Pos,
        Ptg::Uminus => XlUnaryOperator::Neg,
        Ptg::Percent => XlUnaryOperator::Percent,
        _ => return None,
    })
}

/// `RpnContext` (and `BiffRpnContext`): what the machine asks of the workbook a stream belongs
/// to. Errors are the `RpnError`s the workbook raises.
pub trait RpnContext {
    /// The defined name a one-based name index refers to, as the name and the sheet that
    /// scopes it (`XlDefinedName(name, sheet)`).
    fn defined_name(&self, index: u32) -> RpnResult<(String, Option<String>)>;
    /// The sheet names an extern-sheet index spans: one, or two for a 3-D span.
    fn extern_sheets(&self, ixti: u32) -> RpnResult<Vec<String>>;
    /// The sheet names a BIFF5 3-D reference spans (`BiffRpnContext.sheet_span`).
    fn sheet_span(&self, first: u32, last: u32) -> RpnResult<Vec<String>> {
        let _ = (first, last);
        err("this workbook resolves no BIFF5 sheet spans")
    }
}

/// The container family a decoder reads: it selects the operand layouts.
#[derive(Clone, Debug)]
pub enum Family {
    Biff { version: BiffVersion, codepage: String },
    Xlsb,
}

/// Python `bytes.decode(encoding)` for the encodings the workbook readers hand over.
pub fn decode_text(data: &[u8], encoding: &str) -> Option<String> {
    let normalized = encoding.to_ascii_lowercase().replace('-', "_");
    match normalized.as_str() {
        "latin_1" | "latin1" | "iso_8859_1" | "iso8859_1" | "l1" => Some(data.iter().map(|b| *b as char).collect()),
        "utf_16_le" | "utf_16le" | "utf16le" => pystr::decode(data, "utf-16le", Errors::Strict).ok(),
        "utf_8" | "utf8" => pystr::decode(data, "utf-8", Errors::Strict).ok(),
        "ascii" | "us_ascii" => {
            if data.is_ascii() {
                Some(data.iter().map(|b| *b as char).collect())
            } else {
                None
            }
        }
        "cp932" | "ms932" | "mskanji" | "ms_kanji" => decode_cp932(data),
        "cp936" | "ms936" | "gb2312" => pystr::decode(data, "gbk", Errors::Strict).ok(),
        "cp949" | "ms949" | "uhc" => pystr::decode(data, "uhc", Errors::Strict).ok(),
        "cp950" | "ms950" => pystr::decode(data, "big5", Errors::Strict).ok(),
        "johab" | "cp1361" | "ms1361" => {
            let codec = crate::pycodecs::Codec::Cjk(crate::pycodecs::cjk::Cjk::Johab);
            crate::pycodecs::decode(codec, data, crate::pycodecs::Handler::Strict)
                .ok()
                .map(|text| text.iter().map(|&c| char::from_u32(c).unwrap()).collect())
        }
        other => pystr::decode(data, other, Errors::Strict).ok(),
    }
}

/// `cp932` on top of the `shift_jis` table: the single bytes Microsoft adds. The NEC and IBM
/// double-byte extensions of `cp932` are not in the table and fail to decode.
fn decode_cp932(data: &[u8]) -> Option<String> {
    let mut out = String::new();
    let mut start = 0;
    let mut k = 0;
    while k < data.len() {
        let b = data[k];
        let special = match b {
            0x80 => Some('\u{80}'),
            0xA0 => Some('\u{f8f0}'),
            0xFD => Some('\u{f8f1}'),
            0xFE => Some('\u{f8f2}'),
            0xFF => Some('\u{f8f3}'),
            _ => None,
        };
        if let Some(c) = special {
            out.push_str(&pystr::decode(&data[start..k], "shift_jis", Errors::Strict).ok()?);
            out.push(c);
            k += 1;
            start = k;
        } else if (0x81..=0x9F).contains(&b) || (0xE0..=0xFC).contains(&b) {
            k += 2;
        } else {
            k += 1;
        }
    }
    out.push_str(&pystr::decode(&data[start.min(data.len())..], "shift_jis", Errors::Strict).ok()?);
    Some(out)
}

/// `RpnDecoder`: the stack machine over the formula bytes of a BIFF or XLSB cell or name.
pub struct RpnDecoder<'a> {
    view: &'a [u8],
    pos: usize,
    context: Option<&'a dyn RpnContext>,
    family: Family,
    stack: Vec<NodeId>,
}

impl<'a> RpnDecoder<'a> {
    pub fn new(view: &'a [u8], context: Option<&'a dyn RpnContext>, family: Family) -> RpnDecoder<'a> {
        RpnDecoder { view, pos: 0, context, family, stack: Vec::new() }
    }

    /// `decode`: the expression of a stream that consumes exactly and leaves one operand.
    pub fn decode<K: FormulaKind>(mut self, tree: &mut Tree<K>) -> RpnResult<NodeId> {
        while self.pos < self.view.len() {
            self.step(tree)?;
        }
        if self.stack.len() != 1 {
            return err(format!("the token stream left {} operands on the stack", self.stack.len()));
        }
        Ok(self.stack[0])
    }

    fn take(&mut self, count: usize) -> RpnResult<Vec<NodeId>> {
        if self.stack.len() < count {
            return err(format!("a token asked for {} operands but {} remain", count, self.stack.len()));
        }
        Ok(self.stack.split_off(self.stack.len() - count))
    }

    fn version(&self) -> Option<BiffVersion> {
        match &self.family {
            Family::Biff { version, .. } => Some(*version),
            Family::Xlsb => None,
        }
    }

    fn biff8(&self) -> bool {
        self.version().is_some_and(|v| v >= BiffVersion::Biff8)
    }

    fn below(&self, version: BiffVersion) -> bool {
        self.version().is_some_and(|v| v < version)
    }

    fn push<K: FormulaKind>(&mut self, tree: &mut Tree<K>, node: Xl) -> NodeId {
        let id = add(tree, node);
        self.stack.push(id);
        id
    }

    fn step<K: FormulaKind>(&mut self, tree: &mut Tree<K>) -> RpnResult<()> {
        let token = base_ptg(self.read_u8()?)?;
        if let Some(operator) = binary_operator(token) {
            let operands = self.take(2)?;
            self.push(tree, Xl::binary(operands[0], operator, operands[1]));
            return Ok(());
        }
        if let Some(operator) = unary_operator(token) {
            let operands = self.take(1)?;
            self.push(tree, Xl::unary(operator, operands[0]));
            return Ok(());
        }
        match token {
            Ptg::Paren => {
                let operands = self.take(1)?;
                self.push(tree, Xl::paren(operands[0]));
            }
            Ptg::MissArg => {
                self.push(tree, Xl::MissingArgument {});
            }
            Ptg::Attr => self.attr(tree)?,
            Ptg::Err => {
                let code = self.read_u8()?;
                let Some(text) = error_text(code) else {
                    return err(format!("unknown error code {:#x}", code));
                };
                self.push(tree, Xl::error(text));
            }
            Ptg::Bool => {
                let value = self.read_u8()? != 0;
                self.push(tree, Xl::Boolean { value });
            }
            Ptg::Int => {
                let value = self.read_u16()?;
                self.push(tree, Xl::number(Num::Int(BigInt::from(value))));
            }
            Ptg::Num => {
                let number = self.read_double()?;
                self.push(tree, Xl::number(integral(number)));
            }
            Ptg::Str => {
                let node = self.read_string()?;
                self.push(tree, node);
            }
            Ptg::Func => {
                let index = self.read_function_id()?;
                let node = self.call_fixed_arity(index)?;
                self.push(tree, node);
            }
            Ptg::FuncVar => {
                let (index, argc, user_defined) = self.read_function_variable()?;
                let node = self.call_variable_arity(tree, index, argc, user_defined)?;
                self.push(tree, node);
            }
            Ptg::Name => {
                let (name, sheet) = self.read_defined_name()?;
                self.push(tree, Xl::defined_name(name, sheet));
            }
            Ptg::Ref => {
                let node = self.read_reference(tree, false)?;
                self.stack.push(node);
            }
            Ptg::Area => {
                let node = self.read_area(tree, false)?;
                self.stack.push(node);
            }
            Ptg::RefN => {
                let node = self.read_reference(tree, true)?;
                self.stack.push(node);
            }
            Ptg::AreaN => {
                let node = self.read_area(tree, true)?;
                self.stack.push(node);
            }
            Ptg::RefErr | Ptg::RefErr3d | Ptg::AreaErr | Ptg::AreaErr3d => {
                self.skip_reference_error(token)?;
                self.push(tree, Xl::error("#REF!"));
            }
            Ptg::Ref3d => {
                let node = self.read_3d_reference(tree)?;
                self.stack.push(node);
            }
            Ptg::Area3d => {
                let node = self.read_3d_area(tree)?;
                self.stack.push(node);
            }
            Ptg::Array => {
                let node = self.read_array(tree)?;
                self.stack.push(node);
            }
            Ptg::MemArea | Ptg::MemErr | Ptg::MemNoMem | Ptg::MemAreaN | Ptg::MemNoMemN => self.skip_mem_token(token)?,
            Ptg::MemFunc => self.skip_mem_func()?,
            other => return err(format!("the token {:#x} has no decoder", other as u8)),
        }
        Ok(())
    }

    /// The `ptgAttr` rules.
    fn attr<K: FormulaKind>(&mut self, tree: &mut Tree<K>) -> RpnResult<()> {
        let grbit = self.read_u8()?;
        let count = self.read_attr_data()?;
        if grbit & ATTR_CHOOSE != 0 {
            for _ in 0..count as u64 + 1 {
                self.read_attr_data()?;
            }
        }
        if grbit & ATTR_SUM != 0 {
            let operands = self.take(1)?;
            self.push(tree, Xl::call("SUM", operands));
        }
        Ok(())
    }

    fn call_fixed_arity(&mut self, index: u32) -> RpnResult<Xl> {
        let Some((name, lo, _hi)) = builtin_function(index) else {
            return err(format!("unknown fixed-arity function id {:#x}", index));
        };
        if lo < 0 {
            return err(format!("function id {:#x} has no recorded arity", index));
        }
        let arguments = self.take(lo as usize)?;
        Ok(Xl::call(name, arguments))
    }

    fn call_variable_arity<K: FormulaKind>(&mut self, tree: &Tree<K>, index: u32, argc: u8, user_defined: bool) -> RpnResult<Xl> {
        if user_defined {
            let operands = self.take(argc as usize)?;
            let Some((&callee, arguments)) = operands.split_first() else {
                return err("a user-defined call carries no name operand");
            };
            let arguments = arguments.to_vec();
            return match tree.kind(callee).as_xl() {
                Some(Xl::String { value }) => Ok(Xl::call(value.clone(), arguments)),
                Some(Xl::A1Reference { .. } | Xl::R1C1Reference { .. } | Xl::DefinedName { .. }) => Ok(Xl::call_node(callee, arguments)),
                _ => err("a user-defined call has an unspellable name operand"),
            };
        }
        let Some((name, lo, hi)) = builtin_function(index) else {
            return err(format!("unknown function id {:#x}", index));
        };
        let argc_i = argc as i32;
        if lo >= 0 && !(lo <= argc_i && argc_i <= hi) {
            return err(format!("function {} was called with {} of {}..{} arguments", name, argc, lo, hi));
        }
        let arguments = self.take(argc as usize)?;
        Ok(Xl::call(name, arguments))
    }

    // -- primitive readers ---------------------------------------------------------------------

    fn truncated<T>() -> RpnResult<T> {
        err("the token stream ends inside a token")
    }

    pub(crate) fn read_u8(&mut self) -> RpnResult<u8> {
        if self.pos >= self.view.len() {
            return Self::truncated();
        }
        let value = self.view[self.pos];
        self.pos += 1;
        Ok(value)
    }

    pub(crate) fn read_u16(&mut self) -> RpnResult<u16> {
        let raw = self.read_array_n::<2>()?;
        Ok(u16::from_le_bytes(raw))
    }

    pub(crate) fn read_u32(&mut self) -> RpnResult<u32> {
        let raw = self.read_array_n::<4>()?;
        Ok(u32::from_le_bytes(raw))
    }

    pub(crate) fn read_double(&mut self) -> RpnResult<f64> {
        let raw = self.read_array_n::<8>()?;
        Ok(f64::from_le_bytes(raw))
    }

    fn read_array_n<const N: usize>(&mut self) -> RpnResult<[u8; N]> {
        if self.pos + N > self.view.len() {
            return Self::truncated();
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&self.view[self.pos..self.pos + N]);
        self.pos += N;
        Ok(out)
    }

    pub(crate) fn read_bytes(&mut self, count: usize) -> RpnResult<&'a [u8]> {
        if self.pos + count > self.view.len() {
            return Self::truncated();
        }
        let raw = &self.view[self.pos..self.pos + count];
        self.pos += count;
        Ok(raw)
    }

    /// `_read_text`: bytes that do not decode in the encoding are a defect of the stream.
    pub(crate) fn read_text(&mut self, count: usize, encoding: &str) -> RpnResult<String> {
        let raw = self.read_bytes(count)?;
        decode_text(raw, encoding).ok_or_else(|| RpnError(format!("a string token does not decode as {}", encoding)))
    }

    // -- the operand readers of the families ---------------------------------------------------

    fn read_string(&mut self) -> RpnResult<Xl> {
        match self.family.clone() {
            Family::Biff { version, codepage } => {
                let count = self.read_u8()? as usize;
                if version >= BiffVersion::Biff8 {
                    let flags = self.read_u8()?;
                    if flags & 0x01 != 0 {
                        return Ok(Xl::string(self.read_text(2 * count, "utf_16_le")?));
                    }
                    return Ok(Xl::string(self.read_text(count, "latin_1")?));
                }
                Ok(Xl::string(self.read_text(count, &codepage)?))
            }
            Family::Xlsb => {
                let count = self.read_u16()? as usize;
                Ok(Xl::string(self.read_text(2 * count, "utf_16_le")?))
            }
        }
    }

    fn read_function_id(&mut self) -> RpnResult<u32> {
        if self.below(BiffVersion::Biff4) {
            return Ok(self.read_u8()? as u32);
        }
        Ok(self.read_u16()? as u32)
    }

    fn read_function_variable(&mut self) -> RpnResult<(u32, u8, bool)> {
        let argc = self.read_u8()? & 0x7F;
        let index = if self.below(BiffVersion::Biff4) { self.read_u8()? as u32 } else { self.read_u16()? as u32 };
        Ok((index, argc, (index & 0x7FFF) == 0xFF))
    }

    fn read_defined_name(&mut self) -> RpnResult<(String, Option<String>)> {
        let index = match self.version() {
            None => {
                let index = self.read_u16()? as u32;
                self.read_bytes(2)?;
                index
            }
            Some(v) if v >= BiffVersion::Biff8 => self.read_u32()?,
            Some(v) => {
                let index = self.read_u16()? as u32;
                if v < BiffVersion::Biff3 {
                    self.read_bytes(5)?;
                } else if v < BiffVersion::Biff5 {
                    self.read_bytes(8)?;
                } else {
                    self.read_bytes(12)?;
                }
                index
            }
        };
        let Some(context) = self.context else {
            return err("a name token has no workbook to resolve it");
        };
        context.defined_name(index)
    }

    fn read_reference<K: FormulaKind>(&mut self, tree: &mut Tree<K>, relative: bool) -> RpnResult<NodeId> {
        let node = match self.version() {
            None => {
                let row = self.read_u32()?;
                let col_word = self.read_u16()?;
                xlsb_compose(row, col_word)
            }
            Some(_) if self.biff8() => {
                let row_word = self.read_u16()?;
                let col_word = self.read_u16()?;
                self.compose_reference(row_word, col_word & 0xFF, col_word, relative)
            }
            Some(_) => {
                let row_word = self.read_u16()?;
                let col = self.read_u8()? as u16;
                self.compose_reference(row_word, col, row_word, relative)
            }
        };
        Ok(add(tree, node))
    }

    fn read_area<K: FormulaKind>(&mut self, tree: &mut Tree<K>, relative: bool) -> RpnResult<NodeId> {
        let (first, second) = match self.version() {
            None => {
                let first_row = self.read_u32()?;
                let second_row = self.read_u32()?;
                let first_col_word = self.read_u16()?;
                let second_col_word = self.read_u16()?;
                (xlsb_compose(first_row, first_col_word), xlsb_compose(second_row, second_col_word))
            }
            Some(_) if self.biff8() => {
                let first_row = self.read_u16()?;
                let second_row = self.read_u16()?;
                let first_col_word = self.read_u16()?;
                let second_col_word = self.read_u16()?;
                (
                    self.compose_reference(first_row, first_col_word & 0xFF, first_col_word, relative),
                    self.compose_reference(second_row, second_col_word & 0xFF, second_col_word, relative),
                )
            }
            Some(_) => {
                let first_row = self.read_u16()?;
                let second_row = self.read_u16()?;
                let first_col = self.read_u8()? as u16;
                let second_col = self.read_u8()? as u16;
                (
                    self.compose_reference(first_row, first_col, first_row, relative),
                    self.compose_reference(second_row, second_col, second_row, relative),
                )
            }
        };
        let first = add(tree, first);
        let second = add(tree, second);
        Ok(add(tree, Xl::binary(first, XlBinaryOperator::Range, second)))
    }

    fn read_3d_reference<K: FormulaKind>(&mut self, tree: &mut Tree<K>) -> RpnResult<NodeId> {
        let sheets = self.read_3d_sheets()?;
        let node = self.read_reference(tree, false)?;
        Ok(qualify(tree, node, &sheets))
    }

    fn read_3d_area<K: FormulaKind>(&mut self, tree: &mut Tree<K>) -> RpnResult<NodeId> {
        let sheets = self.read_3d_sheets()?;
        let node = self.read_area(tree, false)?;
        Ok(qualify(tree, node, &sheets))
    }

    fn read_3d_sheets(&mut self) -> RpnResult<Vec<String>> {
        let Some(context) = self.context else {
            return err("a 3-D reference has no workbook to resolve its sheets");
        };
        if self.version().is_none() || self.biff8() {
            return context.extern_sheets(self.read_u16()? as u32);
        }
        let externsheet = i16::from_le_bytes(self.read_array_n::<2>()?);
        self.read_bytes(8)?;
        let first = self.read_u16()?;
        let last = self.read_u16()?;
        if externsheet >= 0 {
            return err("a 3-D reference names a sheet of another document");
        }
        if (first == 0xFFFF && last == 0xFFFF) || (first == 0xFFFE && last == 0xFFFE) {
            return err("a 3-D reference names a deleted or unspecified sheet");
        }
        context.sheet_span(first as u32, last as u32)
    }

    /// `BiffRpnDecoder._compose_reference`.
    fn compose_reference(&self, row_word: u16, col: u16, flags_word: u16, relative: bool) -> Xl {
        let biff8 = self.biff8();
        let mut row = if biff8 { row_word as i64 } else { (row_word & 0x3FFF) as i64 };
        let row_relative = flags_word & 0x8000 != 0;
        let col_relative = flags_word & 0x4000 != 0;
        let mut col = col as i64;
        if !relative {
            return Xl::A1Reference { sheets: None, row: row + 1, col: col + 1, relative_row: row_relative, relative_col: col_relative };
        }
        let row_bits = if biff8 { 0x8000 } else { 0x2000 };
        if row_relative && row >= row_bits {
            row -= 2 * row_bits;
        }
        if col_relative && col >= 0x80 {
            col -= 0x100;
        }
        Xl::R1C1Reference {
            sheets: None,
            row: if row_relative { row } else { row + 1 },
            col: if col_relative { col } else { col + 1 },
            relative_row: row_relative,
            relative_col: col_relative,
        }
    }

    fn read_attr_data(&mut self) -> RpnResult<u16> {
        if self.below(BiffVersion::Biff3) {
            return Ok(self.read_u8()? as u16);
        }
        self.read_u16()
    }

    fn read_array<K: FormulaKind>(&mut self, tree: &mut Tree<K>) -> RpnResult<NodeId> {
        if self.version().is_some() {
            return err("this decoder does not read array tokens");
        }
        let mut cols = self.read_u8()? as usize;
        if cols == 0 {
            cols = 256;
        }
        let rows = self.read_u16()? as usize;
        let mut constants = Vec::new();
        for _ in 0..cols * rows {
            let kind = self.read_u8()?;
            match kind {
                0x01 => {
                    let number = self.read_double()?;
                    constants.push(add(tree, Xl::number(integral(number))));
                }
                0x02 => {
                    let count = self.read_u16()? as usize;
                    let text = self.read_text(2 * count, "utf_16_le")?;
                    constants.push(add(tree, Xl::string(text)));
                }
                _ => return err(format!("an array constant of type {:#x} holds no literal", kind)),
            }
        }
        let rows = constants.chunks(cols).map(|c| super::model::XlRow(c.to_vec())).collect();
        Ok(add(tree, Xl::ArrayConstant { rows }))
    }

    fn skip_mem_token(&mut self, token: Ptg) -> RpnResult<()> {
        if self.version().is_none() {
            match token {
                Ptg::MemArea => {
                    self.read_bytes(4)?;
                    let size = self.read_u16()?;
                    if size != 0 {
                        let count = self.read_u16()? as usize;
                        self.read_bytes(12 * count)?;
                    }
                }
                Ptg::MemErr | Ptg::MemNoMem => {
                    self.read_bytes(4)?;
                    let size = self.read_u16()? as usize;
                    self.read_bytes(size)?;
                }
                _ => {
                    let size = self.read_u16()? as usize;
                    self.read_bytes(size)?;
                }
            }
            return Ok(());
        }
        let old = self.below(BiffVersion::Biff3);
        match token {
            Ptg::MemArea => {
                if old {
                    self.read_bytes(3)?;
                    self.read_u8()?;
                } else {
                    self.read_bytes(4)?;
                    self.read_u16()?;
                }
            }
            Ptg::MemErr | Ptg::MemNoMem => {
                self.read_bytes(if old { 4 } else { 6 })?;
            }
            _ => {
                if old {
                    self.read_u8()?;
                } else {
                    self.read_u16()?;
                }
            }
        }
        Ok(())
    }

    fn skip_mem_func(&mut self) -> RpnResult<()> {
        if self.version().is_none() {
            let size = self.read_u16()? as usize;
            self.read_bytes(size)?;
        } else if self.below(BiffVersion::Biff3) {
            self.read_u8()?;
        } else {
            self.read_u16()?;
        }
        Ok(())
    }

    fn skip_reference_error(&mut self, token: Ptg) -> RpnResult<()> {
        let count = if self.version().is_none() {
            match token {
                Ptg::RefErr => 6,
                Ptg::AreaErr => 12,
                Ptg::RefErr3d => 8,
                _ => 14,
            }
        } else {
            let biff8 = self.biff8();
            match token {
                Ptg::RefErr => {
                    if biff8 {
                        4
                    } else {
                        3
                    }
                }
                Ptg::AreaErr => {
                    if biff8 {
                        8
                    } else {
                        6
                    }
                }
                Ptg::RefErr3d => {
                    if biff8 {
                        6
                    } else {
                        17
                    }
                }
                _ => {
                    if biff8 {
                        10
                    } else {
                        20
                    }
                }
            }
        };
        self.read_bytes(count)?;
        Ok(())
    }
}

/// A double that holds an integer is an integer literal.
fn integral(number: f64) -> Num {
    if number.is_finite() && number.fract() == 0.0 {
        if let Some(i) = pynum::whole(number) {
            return Num::Int(i);
        }
    }
    Num::Float(number)
}

/// `XlsbRpnDecoder._compose`.
fn xlsb_compose(row: u32, col_word: u16) -> Xl {
    Xl::A1Reference {
        sheets: None,
        row: row as i64 + 1,
        col: (col_word & 0x3FFF) as i64 + 1,
        relative_row: col_word & 0x8000 != 0,
        relative_col: col_word & 0x4000 != 0,
    }
}

/// `_qualify`: attaches the sheet span of a 3-D token to every reference it contains.
fn qualify<K: FormulaKind>(tree: &mut Tree<K>, node: NodeId, sheets: &[String]) -> NodeId {
    let children = match tree.kind(node).as_xl() {
        Some(Xl::BinaryExpression { left, right, .. }) => Some((*left, *right)),
        _ => None,
    };
    if let Some((left, right)) = children {
        if let Some(left) = left {
            qualify(tree, left, sheets);
        }
        if let Some(right) = right {
            qualify(tree, right, sheets);
        }
    } else if let Some(Xl::A1Reference { sheets: s, .. } | Xl::R1C1Reference { sheets: s, .. }) = tree.kind_mut(node).as_xl_mut() {
        *s = Some(sheets.to_vec());
    }
    node
}
