//! Units of units directly in the package `formats`.

pub mod a3x;
pub mod a3xs;
pub mod asn1;
pub mod cbor;
pub mod csv;
pub mod dexstr;
pub mod dsphp;
pub mod dsstore;
mod dsstore_plist;
pub mod evtx;
pub mod hexload;
mod html_entities;
mod htmlparser;
pub mod httprequest;
pub mod httpresponse;
pub mod idb;
pub mod ifps;
pub mod ifpsstr;
pub mod imgdb;
pub mod imgto;
pub mod imgtp;
pub mod jpeg;
pub mod lnk;
mod mime;
pub mod msgpack;
pub mod pbuf;
pub mod pdfcrypt;
pub mod pkcs7;
pub mod pkcs7sig;
pub mod plist;
pub mod png;
pub mod pyc;
pub mod pym;
pub mod pymstr;
pub mod qr;
pub mod sqlite;
pub mod stego;
pub mod swf;
pub mod winreg;
pub mod xj0;
pub mod xjl;
pub mod xthtml;
pub mod xtjson;
pub mod xtpdf;
pub mod xtxml;

crate::units::unit_entries! {
    "a3x" => a3x::A3x,
    "a3xs" => a3xs::A3xs,
    "asn1" => asn1::Asn1,
    "cbor" => cbor::Cbor,
    "csv" => csv::Csv,
    "dexstr" => dexstr::DexStr,
    "dsphp" => dsphp::DsPhp,

    "dsstore" => dsstore::DsStore,
    "evtx" => evtx::Evtx,
    "hexload" => hexload::HexLoad,
    "httprequest" => httprequest::HttpRequest,
    "httpresponse" => httpresponse::HttpResponse,
    "idb" => idb::Idb,
    "ifps" => ifps::Ifps,
    "ifpsstr" => ifpsstr::IfpsStr,
    "imgdb" => imgdb::ImgDb,
    "imgto" => imgto::ImgTo,
    "imgtp" => imgtp::ImgTp,
    "jpeg" => jpeg::Jpeg,
    "lnk" => lnk::Lnk,
    "msgpack" => msgpack::Msgpack,
    "pbuf" => pbuf::Pbuf,
    "pdfcrypt" => pdfcrypt::PdfCrypt,
    "pkcs7" => pkcs7::Pkcs7,
    "pkcs7sig" => pkcs7sig::Pkcs7Sig,
    "plist" => plist::Plist,
    "png" => png::Png,
    "pyc" => pyc::Pyc,
    "pym" => pym::Pym,
    "pymstr" => pymstr::PyMStr,
    "qr" => qr::Qr,
    "sqlite" => sqlite::Sqlite,
    "stego" => stego::Stego,
    "swf" => swf::Swf,
    "winreg" => winreg::WinReg,
    "xj0" => xj0::Xj0,
    "xjl" => xjl::Xjl,
    "xthtml" => xthtml::XtHtml,
    "xtjson" => xtjson::XtJson,
    "xtpdf" => xtpdf::XtPdf,
    "xtxml" => xtxml::XtXml,
}
