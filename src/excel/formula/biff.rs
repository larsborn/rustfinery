//! Port of `refinery/lib/excel/formula/biff.py`: the BIFF operand layouts of the RPN stack
//! machine. The layouts themselves are the `Family::Biff` arms of [`super::ptg::RpnDecoder`];
//! this is the front of the reference class.

use super::model::FormulaKind;
use super::ptg::{Family, RpnContext, RpnDecoder, RpnResult};
use crate::excel::common::BiffVersion;
use crate::scripts::base::{NodeId, Tree};

/// `BiffRpnContext`: a BIFF workbook also resolves the sheet spans of BIFF5 3-D references
/// (`RpnContext::sheet_span`).
pub use super::ptg::RpnContext as BiffRpnContext;

/// `BiffRpnDecoder`: the stack machine over the formula stream of a BIFF cell or NAME record.
/// `codepage` is the name of the Python codec of the workbook (`cp1252`, `iso-8859-1`, ...),
/// which only versions before BIFF8 use for string tokens.
pub struct BiffRpnDecoder<'a> {
    inner: RpnDecoder<'a>,
}

impl<'a> BiffRpnDecoder<'a> {
    pub fn new(view: &'a [u8], version: BiffVersion, context: Option<&'a dyn RpnContext>, codepage: &str) -> BiffRpnDecoder<'a> {
        BiffRpnDecoder { inner: RpnDecoder::new(view, context, Family::Biff { version, codepage: codepage.to_string() }) }
    }

    pub fn decode<K: FormulaKind>(self, tree: &mut Tree<K>) -> RpnResult<NodeId> {
        self.inner.decode(tree)
    }
}
