//! Units of the group `blockwise`.

pub mod alu;
pub mod arith;
pub mod base;
pub mod bitsnip;
pub mod expr;
pub mod map;
pub mod pack;
pub mod simple;

crate::units::unit_entries! {
    "add" => arith::Add,
    "alu" => alu::Alu,
    "bitrev" => simple::Bitrev,
    "bitsnip" => bitsnip::Bitsnip,
    "byteswap" => simple::Byteswap,
    "map" => map::Map,
    "neg" => arith::Neg,
    "pack" => pack::Pack,
    "rev" => simple::Rev,
    "rotl" => arith::Rotl,
    "rotr" => arith::Rotr,
    "shl" => arith::Shl,
    "shr" => arith::Shr,
    "sub" => arith::Sub,
    "terminate" => simple::Terminate,
    "xor" => arith::Xor,
}
