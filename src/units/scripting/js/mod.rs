//! Scripting units for the language `js`.

pub mod djs;
pub mod ppjscript;

crate::units::unit_entries! {
    "djs" => djs::Djs,
    "ppjscript" => ppjscript::PpJscript,
}
