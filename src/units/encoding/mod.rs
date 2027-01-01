//! Units of the group `encoding`.

pub mod atbash;
pub mod b32;
pub mod b64;
pub mod b65536;
pub mod b85;
pub mod b92;
pub mod base;
pub mod bigint;
pub mod cp1252;
pub mod esc;
pub mod escps;
pub mod escvb;
pub mod hex;
pub mod htmlesc;
pub mod morse;
pub mod netbios;
pub mod puny;
pub mod qp;
pub mod recode;
pub mod url;
pub mod uuenc;
pub mod wshenc;

mod charmaps;
mod codecs;
mod common;
mod html_tables;
mod morse_tables;
mod small_tables;

crate::units::unit_entries! {
    "a85" => b85::A85,
    "atbash" => atbash::Atbash,
    "b32" => b32::B32,
    "b58" => bigint::B58,
    "b62" => bigint::B62,
    "b64" => b64::B64,
    "b65536" => b65536::B65536,
    "b85" => b85::B85,
    "b92" => b92::B92,
    "base" => base::Base,
    "bigint" => bigint::Bigint,
    "cp1252" => cp1252::Cp1252,
    "esc" => esc::Esc,
    "escps" => escps::Escps,
    "escvb" => escvb::Escvb,
    "hex" => hex::Hex,
    "htmlesc" => htmlesc::Htmlesc,
    "morse" => morse::Morse,
    "netbios" => netbios::Netbios,
    "puny" => puny::Puny,
    "qp" => qp::Qp,
    "recode" => recode::Recode,
    "u16" => cp1252::U16,
    "url" => url::Url,
    "uuenc" => uuenc::Uuenc,
    "wshenc" => wshenc::Wshenc,
    "z85" => b85::Z85,
}
