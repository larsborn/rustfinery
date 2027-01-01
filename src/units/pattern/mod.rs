//! Units of the group `pattern`.

pub mod base;
pub mod carve;
pub mod carve_7z;
pub mod carve_der;
pub mod carve_elf;
pub mod carve_json;
pub mod carve_lnk;
pub mod carve_pdf;
pub mod carve_pe;
pub mod carve_png;
pub mod carve_rtf;
pub mod carve_tar;
pub mod carve_xml;
pub mod carve_zip;
pub mod defang;
pub mod dnsdomain;
pub mod mimewords;
pub mod rex;
pub mod structs;
pub mod subfiles;
pub mod url;
pub mod urlguards;
pub mod wallets;
pub mod xtp;
pub mod xtp_lib;
pub mod xtw;

crate::units::unit_entries! {
    "carve" => carve::Carve,
    "carve_7z" => carve_7z::Carve7z,
    "carve_der" => carve_der::CarveDer,
    "carve_elf" => carve_elf::CarveElf,
    "carve_json" => carve_json::CarveJson,
    "carve_lnk" => carve_lnk::CarveLnk,
    "carve_pdf" => carve_pdf::CarvePdf,
    "carve_pe" => carve_pe::CarvePe,
    "carve_png" => carve_png::CarvePng,
    "carve_rtf" => carve_rtf::CarveRtf,
    "carve_tar" => carve_tar::CarveTar,
    "carve_xml" => carve_xml::CarveXml,
    "carve_zip" => carve_zip::CarveZip,
    "csb" => carve::Csb,
    "csd" => carve::Csd,
    "defang" => defang::Defang,
    "dnsdomain" => dnsdomain::DnsDomain,
    "mimewords" => mimewords::MimeWords,
    "resplit" => rex::Resplit,
    "resub" => rex::Resub,
    "rex" => rex::Rex,
    "struct" => structs::Struct,
    "subfiles" => subfiles::Subfiles,
    "urlguards" => urlguards::UrlGuards,
    "xtp" => xtp::Xtp,
    "xtw" => xtw::Xtw,
}
