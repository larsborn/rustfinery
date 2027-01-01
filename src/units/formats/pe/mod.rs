//! Units of `formats.pe` and `formats.pe.dotnet`.

pub mod overlay;
pub mod pecdb;
pub mod pedebloat;
pub mod pefix;
pub mod pemeta;
pub mod peoverlay;
pub mod perc;
pub mod pesig;
pub mod pestrip;

crate::units::unit_entries! {
    "pecdb" => pecdb::PeCdb,
    "pedebloat" => pedebloat::PeDebloat,
    "pefix" => pefix::PeFix,
    "pemeta" => pemeta::PeMeta,
    "peoverlay" => peoverlay::PeOverlay,
    "perc" => perc::PeRc,
    "pesig" => pesig::PeSig,
    "pestrip" => pestrip::PeStrip,
}
