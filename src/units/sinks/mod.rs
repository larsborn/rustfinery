//! Units of the group `sinks`.

pub mod asm;
pub mod dump;
pub mod hexdump;
pub mod hl;
pub mod iemap;
pub mod peek;
pub mod ppjson;
pub mod ppxml;
pub mod pygments;
pub mod term;
pub mod text;
mod unicode_tables;

#[cfg(test)]
mod tests;

crate::units::unit_entries! {
    "asm" => asm::Asm,
    "d2p" => dump::D2p,
    "dump" => dump::Dump,
    "dumprel" => dump::DumpRel,
    "hl" => hl::Hl,
    "hlb" => hl::Hlb,
    "hlg" => hl::Hlg,
    "hls" => hl::Hls,
    "iemap" => iemap::Iemap,
    "peek" => peek::Peek,
    "ppjson" => ppjson::PpJson,
    "ppxml" => ppxml::PpXml,
}
