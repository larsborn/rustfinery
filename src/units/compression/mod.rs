//! Units of the group `compression`.

pub mod aplib;
pub mod blz;
pub mod brotli;
pub mod bz2;
mod bz2_rand;
pub mod decompress;
mod common_a;
pub mod flz;
pub mod huffman;
pub mod jcalg;
pub mod lz4;
pub mod lzf;
pub mod lzg;
pub mod lzip;
pub mod lzjb;
pub mod lzma;
pub mod lzms;
pub mod lzms_tables;
pub mod lznt1;
pub mod lzo;
pub mod lzw;
pub mod lzx;
pub mod mscf;
pub mod nrv;
pub mod pkw;
mod pkw_tables;
pub mod qlz;
pub mod structured;
mod structured_tables;
pub mod szdd;
pub mod zl;
pub mod zstd;

crate::units::unit_entries! {
    "aplib" => aplib::Aplib,
    "blz" => blz::Blz,
    "brotli" => brotli::Brotli,
    "bz2" => bz2::Bz2,
    "decompress" => decompress::Decompress,
    "flz" => flz::Flz,
    "huffman" => huffman::Huffman,
    "jcalg" => jcalg::Jcalg,
    "lz4" => lz4::Lz4,
    "lzf" => lzf::Lzf,
    "lzg" => lzg::Lzg,
    "lzip" => lzip::Lzip,
    "lzjb" => lzjb::Lzjb,
    "lzma" => lzma::Lzma,
    "lznt1" => lznt1::Lznt1,
    "lzo" => lzo::Lzo,
    "lzw" => lzw::Lzw,
    "lzx" => lzx::Lzx,
    "mscf" => mscf::Mscf,
    "nrv2b" => nrv::Nrv2b,
    "nrv2d" => nrv::Nrv2d,
    "nrv2e" => nrv::Nrv2e,
    "pkw" => pkw::Pkw,
    "qlz" => qlz::Qlz,
    "szdd" => szdd::Szdd,
    "zl" => zl::Zl,
    "zstd" => zstd::Zstd,
}
