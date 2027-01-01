//! Port of `refinery/lib/excel/formula/xlsb.py`: the MS-XLSB operand layouts of the RPN stack
//! machine. The layouts themselves are the `Family::Xlsb` arms of [`super::ptg::RpnDecoder`];
//! this is the front of the reference class.

use super::model::FormulaKind;
use super::ptg::{Family, RpnContext, RpnDecoder, RpnResult};
use crate::scripts::base::{NodeId, Tree};

/// `XlsbRpnDecoder`: the stack machine over the formula stream of an MS-XLSB cell or name.
pub struct XlsbRpnDecoder<'a> {
    inner: RpnDecoder<'a>,
}

impl<'a> XlsbRpnDecoder<'a> {
    pub fn new(view: &'a [u8], context: Option<&'a dyn RpnContext>) -> XlsbRpnDecoder<'a> {
        XlsbRpnDecoder { inner: RpnDecoder::new(view, context, Family::Xlsb) }
    }

    pub fn decode<K: FormulaKind>(self, tree: &mut Tree<K>) -> RpnResult<NodeId> {
        self.inner.decode(tree)
    }
}
