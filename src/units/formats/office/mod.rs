//! Units of `formats.office`, and `xtmsi` and `xtmail` of `formats`, which read the same
//! containers.
//!
//! Every module file starts with `#![cfg(any(not(office_only), office_<area>))]`; see
//! `crate::ole`. An entry names the area of its module so that it disappears with it.
#![allow(unexpected_cfgs)]

pub mod docmeta;
pub mod doctxt;
pub mod officecrypt;
pub mod rtfc;
pub mod vba;
pub mod vbapc;
pub mod xlm;
pub mod xlxtr;
pub mod xtdoc;
pub mod xtmail;
pub mod xtmdb;
pub mod xtmsi;
pub mod xtone;
pub mod xtrtf;

macro_rules! office_entries {
    ($($area:ident: $name:literal => $ty:ty),* $(,)?) => {
        pub static ENTRIES: &[crate::unit::Entry] = &[
            $(
                #[cfg(any(not(office_only), $area))]
                crate::unit::Entry { name: $name, new: || Box::new(<$ty>::default()) }
            ),*
        ];
    };
}

// Sorted by unit name. Line format: `office_<area>: "<unit>" => <module>::<Type>,`
office_entries! {
    office_doc: "docmeta" => docmeta::DocMeta,
    office_doc: "doctxt" => doctxt::DocTxt,
    office_crypt: "officecrypt" => officecrypt::OfficeCrypt,
    office_rtf: "rtfc" => rtfc::Rtfc,
    office_vba: "vbamc" => vba::VbaMc,
    office_pcode: "vbapc" => vbapc::VbaPc,
    office_vba: "vbastr" => vba::VbaStr,
    office_xlm: "xlm" => xlm::Xlm,
    office_xlm: "xlmp" => xlm::XlmP,
    office_xls: "xlxtr" => xlxtr::XlXtr,
    office_doc: "xtdoc" => xtdoc::XtDoc,
    office_mail: "xtmail" => xtmail::XtMail,
    office_mdb: "xtmdb" => xtmdb::XtMdb,
    office_msi: "xtmsi" => xtmsi::XtMsi,
    office_one: "xtone" => xtone::XtOne,
    office_rtf: "xtrtf" => xtrtf::XtRtf,
}
