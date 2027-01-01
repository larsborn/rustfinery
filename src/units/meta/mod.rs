//! Units of the group `meta`: they operate on frames and meta variables.

pub mod apply;
pub mod basic;
pub mod cond;
pub mod ef;
pub mod group;
pub mod pick;
pub mod pop;
pub mod scope;
pub mod select;
pub mod sep;
mod util;
pub mod vars;
pub mod xfcc;

#[cfg(test)]
mod tests;

crate::units::unit_entries! {
    "b2f" => pick::B2f,
    "chop" => basic::Chop,
    "cm" => vars::Cm,
    "dedup" => select::Dedup,
    "eat" => vars::Eat,
    "ef" => ef::Ef,
    "emit" => basic::Emit,
    "group" => group::Group,
    "groupby" => group::Groupby,
    "iff" => cond::Iff,
    "iffc" => cond::Iffc,
    "iffid" => cond::Iffid,
    "iffp" => cond::Iffp,
    "iffs" => cond::Iffs,
    "iffx" => cond::Iffx,
    "jamv" => group::Jamv,
    "loop" => apply::Loop,
    "max" => select::Max,
    "min" => select::Min,
    "mvg" => vars::Mvg,
    "p1" => pick::P1,
    "p2" => pick::P2,
    "p3" => pick::P3,
    "pad" => apply::Pad,
    "pick" => pick::Pick,
    "pop" => pop::Pop,
    "push" => basic::Push,
    "put" => basic::Put,
    "qb" => apply::Qb,
    "qf" => apply::Qf,
    "reduce" => apply::Reduce,
    "rmv" => vars::Rmv,
    "sbc" => sep::Sbc,
    "sbs" => sep::Sbs,
    "scan" => vars::Scan,
    "scope" => scope::Scope,
    "sep" => sep::Sep,
    "sorted" => select::Sorted,
    "swap" => vars::Swap,
    "transpose" => group::Transpose,
    "urn" => group::Urn,
    "xfcc" => xfcc::Xfcc,
}
