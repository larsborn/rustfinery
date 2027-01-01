//! Scripting units for the language `vba`.

pub mod dvba;

crate::units::unit_entries! {
    "dvba" => dvba::Dvba,
}
