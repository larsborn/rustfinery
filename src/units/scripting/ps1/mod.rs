//! Scripting units for the language `ps1`.

pub mod dps1;

crate::units::unit_entries! {
    "dps1" => dps1::Dps1,
}
